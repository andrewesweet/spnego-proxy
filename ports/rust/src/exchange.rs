//! One request and its response, between a client connection and a server connection.

use std::cell::Cell;
use std::future::poll_fn;
use std::io;
use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::Poll;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::BytesMut;
use jiff::Timestamp;
use jiff::fmt::rfc2822::DateTimePrinter;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::alarm::Alarm;
use crate::error::{ProxyError, tls_error};
use crate::halves::Halves;
use crate::http::body::{Framing, FramingError, ResponseBody, response_body};
use crate::http::head::{
    Digits, RESPONSE_HOP_BY_HOP, ResponseError, ResponseHead, Version, parse_outlined_response,
};
use crate::http::name::{self, Name};
use crate::http::wire::{
    Coding, CopyError, Gather, Noted, Patience, Progress, ReadError, Source, copy_body,
};
use crate::log;
use crate::splice::Socket;

/// How long to keep reading from a client that has been told the connection is over. Closing with
/// unread data would send a reset, which can destroy the response before the client reads it.
pub const LINGER: Duration = Duration::from_secs(5);

/// What a relayed response leaves behind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Done {
    /// Both connections can carry another exchange.
    Reusable,
    /// The connections end here.
    Closing,
    /// They end here, and the client may still be sending the rest of its request.
    Unread,
}

/// How an exchange failed, and so what the client can still be told.
#[derive(Debug)]
pub enum Failure {
    /// Nothing of a final response has been sent, so this one can be.
    Answer(ProxyError, String),
    /// The request was fully consumed and no interim response was sent.
    Reusable(ProxyError, String),
    /// The response broke off half way. The client must not take it for a complete one.
    CutShort(String),
    /// The client connection is of no more use.
    ClientGone(String),
}

/// What the response depends on besides the server.
#[derive(Clone, Debug)]
pub struct Terms<'a> {
    pub method: &'a [u8],
    pub client: Version,
    /// The client holds the body back until it is told to continue.
    pub expects_continue: bool,
    /// The client connection ends with this response, whatever the server says.
    pub closing: bool,
    /// The server is the upstream proxy, where a 407 is about this proxy's own login.
    pub authenticated: bool,
    pub pseudonym: &'a str,
    pub response_timeout: Option<Duration>,
    pub shutdown: &'a CancellationToken,
}

/// The version of a message as Via writes it.
pub fn version_digits(version: Version) -> &'static [u8] {
    &version.as_str().as_bytes()[5..]
}

/// Sends `head` and the request body, and relays the response. The two overlap: a server may
/// answer before it has the whole body, and a client may wait for `100 Continue` to send it.
///
/// An error answer ends the upload. After any other the server gets the rest of it. A server whose
/// upload has stopped learns of that end only when its answer pauses.
///
/// `alarm` keeps the limits on the waits for the server.
pub async fn exchange<C, S>(
    client: (&mut C, &mut BytesMut),
    server: (&mut S, &mut BytesMut),
    head: &[u8],
    framing: Framing,
    terms: &Terms<'_>,
    alarm: &mut Alarm,
) -> Result<Done, Failure>
where
    C: Halves,
    S: Halves,
{
    let (mut client_read, mut client_write) = client.0.halves();
    let (mut server_read, mut server_write) = server.0.halves();
    let patience = Patience::new(terms.response_timeout);
    let bodiless = matches!(framing, Framing::None | Framing::Length(0));
    patience.consumed.store(bodiless, Ordering::Relaxed);
    let mut head = head;
    if bodiless && sent_at_once(&mut server_write, &mut head).await {
        // Nothing is left that could overlap with the answer.
        patience.set(Progress::Sent(Instant::now()));
        let mut source = Source::with_patience(&mut server_read, server.1, &patience, alarm);
        let result = async {
            let head = final_head(&mut source, &mut client_write, &patience, terms).await?;
            relay_response(head, &mut source, &mut client_write, &patience, terms).await
        };
        return match result.await {
            Ok(true) => Ok(Done::Reusable),
            Ok(false) => Ok(Done::Closing),
            Err(failure) => Err(softened(failure, &patience, terms)),
        };
    }
    let course = Course {
        uploading: AtomicBool::new(!terms.expects_continue),
        ..Course::default()
    };

    let client = (&mut client_read, client.1);
    let send = send_request(
        client,
        &mut server_write,
        head,
        framing,
        terms,
        &patience,
        &course,
    );
    tokio::pin!(send);
    let mut sending = true;
    let result = {
        let answer = async {
            let mut source = Source::with_patience(&mut server_read, server.1, &patience, alarm);
            let head = final_head(&mut source, &mut client_write, &patience, terms).await?;
            course.server_answered.store(true, Ordering::Relaxed);
            if head.status >= 400 {
                course.upload_ends.store(true, Ordering::Relaxed);
            }
            if patience.answer_begins() {
                course.uploading.store(true, Ordering::Relaxed);
            }
            relay_response(head, &mut source, &mut client_write, &patience, terms).await
        };
        tokio::pin!(answer);
        let mut answer_first = true;
        loop {
            // They take turns at being first. Either could use up what tokio lets a task do in one
            // go, each time, and the other would then never see that its socket is ready.
            let event = poll_fn(|cx| {
                answer_first = !answer_first;
                let ended = course.upload_ends.load(Ordering::Relaxed);
                for turn in [answer_first, !answer_first] {
                    if turn {
                        if let Poll::Ready(result) = answer.as_mut().poll(cx) {
                            return Poll::Ready(Event::Answered(result));
                        }
                    } else if sending && let Poll::Ready(outcome) = send.as_mut().poll(cx) {
                        return Poll::Ready(Event::Uploaded(outcome));
                    }
                }
                // The upload may have had its turn before the answer ended it.
                if course.upload_ends.load(Ordering::Relaxed) != ended {
                    cx.waker().wake_by_ref();
                }
                Poll::Pending
            });
            match event.await {
                Event::Uploaded(outcome) => {
                    sending = false;
                    // There is none if the upload stopped after the answer had begun.
                    if let Some(outcome) = outcome {
                        patience.set(after_upload(outcome)?);
                    }
                }
                // Part of the request may still be unread. Then neither connection can be reused, as
                // `relay_response` has seen in the progress.
                Event::Answered(result) => break result,
            }
        }
    };
    course.answer_over.store(true, Ordering::Relaxed);
    let consumed = || patience.consumed.load(Ordering::Relaxed);
    match result {
        Ok(true) => Ok(Done::Reusable),
        Ok(false) => {
            if sending
                && course.uploading.load(Ordering::Relaxed)
                && !course.upload_ends.load(Ordering::Relaxed)
            {
                finish_upload(send, &mut server_read, &patience).await;
            }
            Ok(if consumed() {
                Done::Closing
            } else {
                Done::Unread
            })
        }
        Err(failure) => Err(softened(failure, &patience, terms)),
    }
}

/// Sends as much of `head` as the server takes now. Returns whether that was all of it.
async fn sent_at_once<W: AsyncWrite + Unpin>(server: &mut W, head: &mut &[u8]) -> bool {
    poll_fn(|cx| {
        if !head.is_empty() {
            // An error comes back with the next write.
            let Poll::Ready(Ok(sent)) = Pin::new(&mut *server).poll_write(cx, head) else {
                return Poll::Ready(false);
            };
            *head = &head[sent..];
        }
        let flushed = Pin::new(&mut *server).poll_flush(cx);
        Poll::Ready(head.is_empty() && matches!(flushed, Poll::Ready(Ok(()))))
    })
    .await
}

/// The client can go on after a failure if its request is over and no answer to it has begun.
fn softened(failure: Failure, patience: &Patience, terms: &Terms<'_>) -> Failure {
    match failure {
        Failure::Answer(error, text)
            if !terms.closing
                && patience.consumed.load(Ordering::Relaxed)
                && !patience.interim.load(Ordering::Relaxed) =>
        {
            Failure::Reusable(error, text)
        }
        failure => failure,
    }
}

/// What the two directions of an exchange tell each other.
#[derive(Default)]
struct Course {
    /// A server can answer before the upload finishes. The final head may still be buffered when
    /// the client stops sending the request.
    server_answered: AtomicBool,
    /// All of the answer has been relayed, or it failed.
    answer_over: AtomicBool,
    /// No more of the request goes out, although it is not whole.
    upload_ends: AtomicBool,
    /// Without this a client that waited to be asked for its body will not send it any more.
    uploading: AtomicBool,
}

/// Sends the request until it is whole or refused. An upload that stops after the answer has begun
/// has no outcome: this then goes on until the server has been told, if the answer needs that.
async fn send_request<R, W>(
    client: (&mut R, &mut BytesMut),
    server: &mut W,
    head: &[u8],
    framing: Framing,
    terms: &Terms<'_>,
    patience: &Patience,
    course: &Course,
) -> Option<Result<(), CopyError>>
where
    R: AsyncRead + Unpin + Socket,
    W: AsyncWrite + Unpin + Socket,
{
    let outcome = {
        let mut upload = pin!(upload(
            client, server, head, framing, terms, patience, course
        ));
        poll_fn(|cx| {
            if course.upload_ends.load(Ordering::Relaxed) {
                return Poll::Ready(None);
            }
            upload.as_mut().poll(cx).map(Some)
        })
        .await
    };
    match outcome {
        // The answer has begun and does not depend on the rest of the request.
        Some(Err(_)) if course.server_answered.load(Ordering::Relaxed) => {
            course.upload_ends.store(true, Ordering::Relaxed);
            patience.set(Progress::Refused(Instant::now()));
        }
        Some(outcome) => return Some(outcome),
        None => {}
    }
    if !course.answer_over.load(Ordering::Relaxed) {
        patience.answer_pauses().await;
        // With TLS this first finishes a record that the stop cut in half. That may take until the
        // server reads again, and before that it could not see the end either.
        let _ = server.shutdown().await;
    }
    None
}

/// Sends `head` and the whole body.
async fn upload<R, W>(
    client: (&mut R, &mut BytesMut),
    server: &mut W,
    head: &[u8],
    framing: Framing,
    terms: &Terms<'_>,
    patience: &Patience,
    course: &Course,
) -> Result<(), CopyError>
where
    R: AsyncRead + Unpin + Socket,
    W: AsyncWrite + Unpin + Socket,
{
    let mut out = Gather::new(Noted::new(server, patience));
    out.write_all(head).await.map_err(CopyError::Write)?;
    let coding = if framing == Framing::Chunked {
        Coding::Chunked { trailers: false }
    } else {
        Coding::Identity
    };
    let mut source = Source::heard_by(client.0, client.1, patience);
    if terms.expects_continue && !matches!(framing, Framing::None | Framing::Length(0)) {
        // The server's turn: it may not keep the client waiting for longer than the limit.
        out.flush().await.map_err(CopyError::Write)?;
        patience.set(Progress::AwaitingContinue(Instant::now()));
        source.arrival().await.map_err(CopyError::Read)?;
        patience.may_send();
        course.uploading.store(true, Ordering::Relaxed);
    }
    copy_body(&mut source, framing, &mut out, coding).await
}

/// How far the request has got when nothing more of it will be sent.
fn after_upload(outcome: Result<(), CopyError>) -> Result<Progress, Failure> {
    match outcome {
        Ok(()) => Ok(Progress::Sent(Instant::now())),
        // A server that stopped listening may still have answered, so keep reading.
        Err(CopyError::Write(_)) => Ok(Progress::Refused(Instant::now())),
        Err(CopyError::Malformed) => Err(Failure::Answer(
            ProxyError::BadRequest,
            CopyError::Malformed.to_string(),
        )),
        Err(error) => Err(Failure::ClientGone(error.to_string())),
    }
}

enum Event<U, A> {
    Uploaded(U),
    Answered(A),
}

/// Passes on the rest of an upload whose answer is complete, for as long as the server takes it.
async fn finish_upload<T>(
    mut send: Pin<&mut impl Future<Output = T>>,
    server: &mut (impl AsyncRead + Unpin),
    patience: &Patience,
) {
    let mut watched = true;
    loop {
        tokio::select! {
            biased;
            _ = &mut send => return,
            read = async { server.read(&mut [0; 1]).await }, if watched => match read {
                // The server may have closed only its sending. If not, it refuses the next write.
                // Any bytes here belong to no answer, and must not keep this loop busy.
                Ok(_) => watched = false,
                Err(_) => return,
            },
            () = patience.upload_stalls() => return,
        }
    }
}

/// Reads up to the final response head, relaying the interim responses before it.
pub async fn final_head<R, W>(
    source: &mut Source<'_, R>,
    client: &mut W,
    patience: &Patience,
    terms: &Terms<'_>,
) -> Result<ResponseHead, Failure>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    loop {
        let raw = source.head().await.map_err(|error| {
            let answer = match &error {
                ReadError::CutShort if terms.method == b"CONNECT" => {
                    ProxyError::ConnectionTerminated
                }
                ReadError::TooLarge { .. } | ReadError::CutShort | ReadError::BareLf => {
                    ProxyError::UnparseableResponse
                }
                ReadError::Io(e) => broken(e),
                ReadError::Closed => ProxyError::ConnectionTerminated,
            };
            Failure::Answer(answer, error.to_string())
        })?;
        let head = parse_outlined_response(&raw, source.outline()).map_err(|error| {
            let answer = match error {
                ResponseError::Field(_) => ProxyError::MalformedResponseHeader,
                ResponseError::Syntax(_) | ResponseError::BareLf => ProxyError::UnparseableResponse,
            };
            Failure::Answer(answer, error.to_string())
        })?;
        // RFC 9110 §7.8: no Upgrade field was sent, so there is nothing to switch to.
        if head.status == 101 {
            return Err(Failure::Answer(
                ProxyError::UnparseableResponse,
                "the server switched protocols without being asked".into(),
            ));
        }
        if terms.method == b"CONNECT" {
            if head.status > 599
                || (head.version == Version::Http10
                    && head.fields.contains(name::TRANSFER_ENCODING))
            {
                return Err(Failure::Answer(
                    ProxyError::UnparseableResponse,
                    "invalid CONNECT response".into(),
                ));
            }
            if !(200..300).contains(&head.status) {
                crate::http::body::content_length(&head.fields).map_err(|e| {
                    Failure::Answer(ProxyError::InvalidContentLength, e.to_string())
                })?;
            }
        }
        if !head.is_interim() {
            if terms.authenticated && head.status == 407 {
                return Err(Failure::Answer(
                    ProxyError::AuthenticationRejected,
                    "the upstream proxy answered 407".into(),
                ));
            }
            return Ok(head);
        }
        // RFC 9112 §6.1. Such a server connection must end, whatever the final response says.
        if head.version == Version::Http10 && head.fields.contains(name::TRANSFER_ENCODING) {
            return Err(Failure::Answer(
                ProxyError::UnparseableResponse,
                "an HTTP/1.0 interim response has a Transfer-Encoding".into(),
            ));
        }
        if head.status == 100 {
            patience.may_send();
        }
        // RFC 9110 §15.2: an HTTP/1.0 client cannot parse an interim response.
        if terms.client == Version::Http11 {
            patience.interim.store(true, Ordering::Relaxed);
            let mut out = Gather::new(&mut *client);
            response_head(head, None, false, terms, out.head());
            out.flush()
                .await
                .map_err(|e| Failure::ClientGone(e.to_string()))?;
        }
    }
}

/// What a failed read of an answer means.
pub(crate) fn broken(error: &io::Error) -> ProxyError {
    if error.kind() == io::ErrorKind::TimedOut {
        ProxyError::ResponseTimeout
    } else {
        tls_error(error).unwrap_or(ProxyError::ConnectionTerminated)
    }
}

/// Relays a final response and its body. Returns whether the connections can be used again.
pub async fn relay_response<R, W>(
    head: ResponseHead,
    source: &mut Source<'_, R>,
    client: &mut W,
    patience: &Patience,
    terms: &Terms<'_>,
) -> Result<bool, Failure>
where
    R: AsyncRead + Unpin + Socket,
    W: AsyncWrite + Unpin + Socket,
{
    let body = response_body(&head, terms.method).map_err(|error| {
        let answer = match error {
            FramingError::ContentLength => ProxyError::InvalidContentLength,
            FramingError::TransferEncoding | FramingError::Both => ProxyError::UnparseableResponse,
        };
        Failure::Answer(answer, error.to_string())
    })?;
    if body.framing == Framing::UntilClose {
        patience.until_close.store(true, Ordering::Relaxed);
    }
    if body.chunked && head.fields.contains(name::CONTENT_LENGTH) {
        log!(Warn, "TE/CL conflict resolved",
            "direction" => "response",
            "action" => "removed Content-Length per RFC 9112 §6.3",
            "transfer_encoding" => join(&head, name::TRANSFER_ENCODING),
            "content_length" => join(&head, name::CONTENT_LENGTH));
    }
    let reusable = !terms.closing
        && !head.closes()
        && !body.suspect
        && body.framing != Framing::UntilClose
        && matches!(patience.progress(), Progress::Sent(_))
        && !terms.shutdown.is_cancelled();

    let coding = if body.framing == Framing::Chunked && terms.client == Version::Http11 {
        Coding::Chunked { trailers: true }
    } else {
        Coding::Identity
    };
    let mut out = Gather::new(client);
    response_head(head, Some(&body), !reusable, terms, out.head());
    match copy_body(source, body.framing, &mut out, coding).await {
        Ok(()) => {
            // The client sees the end of such a body only when the sending ends, and it may wait
            // for that before it sends the rest of its request.
            let until_close =
                body.framing == Framing::UntilClose || (body.chunked && coding == Coding::Identity);
            if until_close && matches!(patience.progress(), Progress::Overlapping(_)) {
                let _ = out.shutdown().await;
            }
            Ok(reusable)
        }
        Err(error @ CopyError::Write(_)) => Err(Failure::ClientGone(error.to_string())),
        // A bad chunk can arrive with the head. Discard both while they
        // are still buffered. Reading more (including EOF) flushes them first.
        Err(error @ CopyError::Malformed) if !out.started() => Err(Failure::Answer(
            ProxyError::UnparseableResponse,
            error.to_string(),
        )),
        Err(error) => Err(Failure::CutShort(error.to_string())),
    }
}

fn join(head: &ResponseHead, name: Name<'_>) -> String {
    let values: Vec<_> = head
        .fields
        .get_all(name)
        .map(String::from_utf8_lossy)
        .collect();
    values.join(", ")
}

thread_local! {
    /// The second of the last date, and that date as text.
    static DATE: Cell<(u64, [u8; 29])> = const { Cell::new((u64::MAX, [0; 29])) };
}

/// The time now, as in `Sun, 06 Nov 1994 08:49:37 GMT`.
pub(crate) fn http_date() -> [u8; 29] {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let (second, text) = DATE.get();
    if second == now {
        return text;
    }
    let text = date_text(now);
    DATE.set((now, text));
    text
}

fn date_text(second: u64) -> [u8; 29] {
    let time = i64::try_from(second).ok();
    let time = time.and_then(|second| Timestamp::from_second(second).ok());
    DateTimePrinter::new()
        .timestamp_to_rfc9110_string(&time.unwrap_or(Timestamp::MAX))
        .ok()
        .and_then(|text| text.as_bytes().try_into().ok())
        .expect("every year from 1970 to 9999 has this form")
}

/// Writes a response head for the client. Interim responses and successful
/// CONNECTs have no HTTP body and must carry no framing fields.
pub(crate) fn response_head(
    mut head: ResponseHead,
    body: Option<&ResponseBody>,
    close: bool,
    terms: &Terms<'_>,
    out: &mut Vec<u8>,
) {
    head.fields.remove_hop_by_hop(RESPONSE_HOP_BY_HOP);
    let chunked = body.is_some_and(|body| body.chunked) && terms.client == Version::Http11;
    if !chunked {
        head.fields.remove(name::TRAILER);
    }
    head.fields.push_parts(
        name::VIA,
        &[
            version_digits(head.version),
            b" ",
            terms.pseudonym.as_bytes(),
        ],
    );
    let status = Digits::new(head.status.into());
    if body.is_some() && terms.method == b"CONNECT" {
        head.fields.push_parts(
            name::PROXY_STATUS,
            &[b"spnego-proxy; received-status=", status.as_bytes()],
        );
    }
    // RFC 9110 §6.6.1. The head has only just arrived, so now is the time of receipt.
    if !head.fields.contains(name::DATE) {
        head.fields.push_parts(name::DATE, &[&http_date()]);
    }
    if let Some(body) = body {
        if let Some(length) = body.length {
            let length = Digits::new(length);
            head.fields
                .push_parts(name::CONTENT_LENGTH, &[length.as_bytes()]);
        } else if chunked {
            head.fields
                .push_parts(name::TRANSFER_ENCODING, &[b"chunked"]);
        }
    }
    if close {
        head.fields.push_parts(name::CONNECTION, &[b"close"]);
    }
    // RFC 9112 §2.3: the version is this proxy's own. Via tells which one arrived.
    for part in [b"HTTP/1.1 ", status.as_bytes(), b" ", &head.reason, b"\r\n"] {
        out.extend_from_slice(part);
    }
    head.fields.write_to(out);
    out.extend_from_slice(b"\r\n");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_have_the_form_of_http() {
        assert_eq!(&date_text(784_111_777), b"Sun, 06 Nov 1994 08:49:37 GMT");
        assert_eq!(&date_text(u64::MAX), b"Thu, 30 Dec 9999 22:00:00 GMT");
        // The remembered text goes with its second.
        let before = date_text(0);
        DATE.set((0, before));
        assert_ne!(http_date(), before);
        assert_eq!(DATE.get().1, http_date());
    }
}
