use std::cell::Cell;
use std::future::poll_fn;
use std::io;
use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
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
use crate::room::Relief;
use crate::splice::Socket;

/// How long to read from a client after telling it the connection is over. Closing with unread
/// data sends a reset that can destroy the response before the client reads it.
pub const LINGER: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Done {
    Reusable,
    Closing,
    Unread,
}

#[derive(Debug)]
pub enum Failure {
    Answer(ProxyError, String),
    Reusable(ProxyError, String),
    CutShort(String),
    ClientGone(String),
}

#[derive(Clone, Debug)]
pub struct Terms<'a> {
    pub method: &'a [u8],
    pub client: Version,
    pub expects_continue: bool,
    pub closing: bool,
    pub authenticated: bool,
    pub pseudonym: &'a str,
    pub response_timeout: Option<Duration>,
    pub shutdown: &'a CancellationToken,
    pub waiting: &'a AtomicUsize,
}

pub fn version_digits(version: Version) -> &'static [u8] {
    &version.as_str().as_bytes()[5..]
}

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
        body_is_coming: AtomicBool::new(!terms.expects_continue),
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
                course.body_is_coming.store(true, Ordering::Relaxed);
            }
            relay_response(head, &mut source, &mut client_write, &patience, terms).await
        };
        tokio::pin!(answer);
        let mut answer_first = true;
        loop {
            // They take turns: either could use up tokio's task budget every time and starve the other.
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
                if course.upload_ends.load(Ordering::Relaxed) != ended {
                    cx.waker().wake_by_ref();
                }
                Poll::Pending
            });
            match event.await {
                Event::Uploaded(outcome) => {
                    sending = false;
                    if let Some(outcome) = outcome {
                        patience.set(after_upload(outcome)?);
                    }
                }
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
                && course.body_is_coming.load(Ordering::Relaxed)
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

async fn sent_at_once<W: AsyncWrite + Unpin>(server: &mut W, head: &mut &[u8]) -> bool {
    poll_fn(|cx| {
        if !head.is_empty() {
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

#[derive(Default)]
struct Course {
    server_answered: AtomicBool,
    answer_over: AtomicBool,
    upload_ends: AtomicBool,
    body_is_coming: AtomicBool,
}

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
        Some(Err(_)) if course.server_answered.load(Ordering::Relaxed) => {
            course.upload_ends.store(true, Ordering::Relaxed);
            patience.set(Progress::Refused(Instant::now()));
        }
        Some(outcome) => return Some(outcome),
        None => {}
    }
    if !course.answer_over.load(Ordering::Relaxed) {
        patience.answer_pauses().await;
        // With TLS this first finishes a record that was cut in half. The server may have to read for it.
        let _ = server.shutdown().await;
    }
    None
}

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
        out.flush().await.map_err(CopyError::Write)?;
        patience.set(Progress::AwaitingContinue(Instant::now()));
        source.arrival().await.map_err(CopyError::Read)?;
        patience.may_send();
        course.body_is_coming.store(true, Ordering::Relaxed);
    }
    copy_body(&mut source, framing, &mut out, coding, None).await
}

fn after_upload(outcome: Result<(), CopyError>) -> Result<Progress, Failure> {
    match outcome {
        Ok(()) => Ok(Progress::Sent(Instant::now())),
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
                Ok(_) => watched = false,
                Err(_) => return,
            },
            () = patience.upload_stalls() => return,
        }
    }
}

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

pub(crate) fn broken(error: &io::Error) -> ProxyError {
    if error.kind() == io::ErrorKind::TimedOut {
        ProxyError::ResponseTimeout
    } else {
        tls_error(error).unwrap_or(ProxyError::ConnectionTerminated)
    }
}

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
    // A client may read nothing until its request is complete.
    let sent = matches!(patience.progress(), Progress::Sent(_));
    let relief = sent.then_some(Relief {
        shutdown: terms.shutdown,
        waiting: terms.waiting,
        response_timeout: terms.response_timeout,
    });
    match copy_body(source, body.framing, &mut out, coding, relief).await {
        Ok(()) => {
            // The client may wait for the end of such a body before it sends the rest of its request.
            let until_close =
                body.framing == Framing::UntilClose || (body.chunked && coding == Coding::Identity);
            if until_close && matches!(patience.progress(), Progress::Overlapping(_)) {
                let _ = out.shutdown().await;
            }
            Ok(reusable)
        }
        Err(error @ CopyError::Write(_)) => Err(Failure::ClientGone(error.to_string())),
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
    static DATE: Cell<(u64, [u8; 29])> = const { Cell::new((u64::MAX, [0; 29])) };
}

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

/// Interim responses and successful CONNECTs have no body and carry no framing fields.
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
        let before = date_text(0);
        DATE.set((0, before));
        assert_ne!(http_date(), before);
        assert_eq!(DATE.get().1, http_date());
    }
}
