------------------------------ MODULE Tunnel ------------------------------
EXTENDS Naturals, Sequences, FiniteSets, TLC

\* S: whether the limit for the set-up is on (6), Steps: how many steps of time it
\* is long. K: client connections served at once (19), 0 is no limit.
CONSTANTS N, B, M, R, S, Steps, T, K, Mode, Link, Features, Fault, Path, Trace
ASSUME B >= 1  \* 13. Even a single payload byte must fit.
\* Features restrict the environment and select projections for small checks.
\* Path is a finite prefix of event labels. Beyond it all enabled actions compete.
\* 17,18. A kept hop is a historical hand-off. Pool ownership is separate.
\* 19. slots is the count that the proxy keeps. Full counts the connections. What a
\* client meets that gets no place is in Places.tla. Here it just has none yet.
VARIABLES x, stop, deadline, exited, pc, last, idlePool, slots
v == <<x,stop,deadline,exited,pc,last,idlePool,slots>>
E == 1..N
U == "up"
D == "down"
Dirs == {U,D}
Other(d) == IF d=U THEN D ELSE U
\* Side names use the direction originating there. U is the client.
Pair(a) == [d \in Dirs |-> a]
On(f) == f \in Features
Bad(f) == Fault=f
InitX(e) ==
 [\* 4-7,12,14. Distinguish sent, queued, read and part-written.
  requestHere |-> FALSE, wireHere |-> FALSE, here |-> Pair(0), finHere |-> Pair(FALSE),
  partial |-> FALSE, tokenReady |-> ~On("tokensWait"), lostOpen |-> FALSE,
  \* 15,16. known: the proxy knows that everything passed on is acknowledged. late:
  \* room came after T had found none.
  \* 9,12,15. Ghost evidence of a failed final write, and drain origin.
  tried |-> Pair(FALSE), abortDrain |-> FALSE, cutClose |-> FALSE,
  mode |-> Mode, link |-> Link, phase |-> "new", req |-> "-", admitted |-> FALSE,
  answer |-> "-", code |-> 0, error |-> "-", finals |-> 0, head |-> "none",
  hop |-> "none", asks |-> 0, reply |-> "-", wire |-> "-", agreed |-> FALSE, lengthHint |-> FALSE, offered |-> 200, unacked |-> Pair(FALSE), known |-> Pair(TRUE), late |-> Pair(FALSE),
  contacted |-> FALSE, target |-> 0, cause |-> "-", conn |-> e, clean |-> FALSE,
  challenge |-> FALSE, token |-> "-", reuseOK |-> TRUE, retry |-> FALSE,
  body |-> "none", bodyHeld |-> FALSE, content |-> <<>>, out |-> <<>>,
  framing |-> "-", remote |-> FALSE, marked |-> FALSE, persistent |-> FALSE,
  clientOpen |-> TRUE, sent |-> Pair(<<>>), received |-> Pair(<<>>),
  passed |-> Pair(<<>>), seen |-> Pair(<<>>), room |-> Pair(~On("blocked")),
  ended |-> Pair(FALSE), endRead |-> Pair(FALSE), endPassed |-> Pair(FALSE),
  endSeen |-> Pair(FALSE), dropped |-> Pair(FALSE), gone |-> Pair(FALSE),
  noticed |-> Pair(FALSE), reset |-> Pair(FALSE), reading |-> Pair(TRUE),
  finish |-> Pair("-"), drainTo |-> "-", expired |-> "-", ignored |-> FALSE,
  idleEpoch |-> FALSE, writeEpoch |-> Pair(FALSE), pulse |-> FALSE,
  causeAtAnswer |-> "-", framed2xx |-> FALSE, authLeak |-> FALSE, extra |-> FALSE,
  \* 4. The connections that the far side accepted for this request. 6. The clock
  \* of the proxy, and the true time since the admission. How TLS failed. 9. Who refused.
  \* 14-17. Why the tunnel ended.
  \* 16. F has passed since T. 20. The lines written about this tunnel.
  \* 19. The client connection has been taken from the listen queue.
  opened |-> {}, broke |-> "-", timer |-> 0, age |-> 0, taken |-> K=0, says |-> "-", why |-> "-", waited |-> FALSE, log |-> <<>>]
Init == /\ x=[e \in E |-> InitX(e)] /\ stop=FALSE /\ deadline="off" /\ exited=FALSE
        /\ pc=0 /\ last="-" /\ slots=0
        /\ idlePool=IF On("idlePool") THEN {0} ELSE {}
Label(e,a) == IF e=2 THEN "2." \o a ELSE a
Record(a) ==
 /\ IF pc<Len(Path) THEN /\ Path[pc+1]=a /\ pc'=pc+1
                     ELSE /\ ~On("script") /\ pc'=pc
 /\ last'=IF Trace THEN a ELSE "-"
\* 19. A slot is free when the client connection is closed, and not before.
Freed(p,q) ==
 CASE Bad("slotLeak") -> FALSE
   [] Bad("drainFree") -> p.phase#"draining" /\ (q.phase="draining" \/ (p.clientOpen /\ ~q.clientOpen))
   [] OTHER -> p.clientOpen /\ ~q.clientOpen
Begun(p,q) == IF Bad("silentFree") THEN ~p.admitted /\ q.admitted ELSE ~p.taken /\ q.taken
Put(e,a,y) ==
 /\ slots'=IF K=0 THEN 0 ELSE slots+(IF Begun(x[e],y) THEN 1 ELSE 0)
                              -(IF x[e].taken /\ slots>0 /\ Freed(x[e],y) THEN 1 ELSE 0)
 /\ Record(Label(e,a))
 /\ x'=[x EXCEPT ![e]=y]
 /\ idlePool'=IF y.hop="kept" /\ x[e].hop#"kept" THEN idlePool \cup {y.conn} ELSE idlePool
 /\ UNCHANGED <<stop,deadline,exited>>
Done(p) == p.phase="done"
Open(p) == p.phase="open"
Reach(p) == p.phase="reaching"
Ref(p) == p.phase="refusing"
Drain(p) == p.phase="draining"
Both(f) == f[U] /\ f[D]
Either(f) == f[U] \/ f[D]
Held(p,d) == IF p.dropped[d] THEN 0 ELSE Len(p.received[d])-Len(p.passed[d])
Pending(p,d) == Held(p,d)>0 \/ (d=D /\ p.head="held")
Tunnelled(p) == p.answer="success"
TLS(p) == p.link="tls12" /\ p.endRead[D] /\ p.answer="success"
Timed(p) == p.expired \in {"idle","writeup","writedown"}
Dead == deadline="expired"
\* 14. The only two normal ends: both ends passed on, or a TLS 1.2 end passed on.
Whole(p) == Both(p.endPassed) \/ (TLS(p) /\ p.endPassed[D])
Set(p,w) == IF p.why="-" THEN w ELSE p.why
\* 19. The clients that are served, from the state of their connections.
Serving == {e \in E : x[e].taken /\ x[e].clientOpen}
\* 12,16,17. Final passes use a separate guard after expiry.
Live(p) == ~Done(p) /\ ~Dead /\ ~Timed(p) /\ p.expired#"drain"
Ready(p) == Reach(p) /\ p.cause="-" /\ ~Either(p.gone) /\ p.expired="-"
Valid(q) == q \in {"good","zone","zero"}
Allowed(q) == Valid(q) \/ (Bad("default443") /\ q="host")
              \/ (Bad("content") /\ q="length") \/ (Bad("hostPort") /\ q="port")
Choice == IF On("room") THEN BOOLEAN ELSE {TRUE}
\* 1-3 visible client. Classes represent parsed values, not HTTP grammar.
ClientCONNECT(e,p) ==
 /\ p.req="-"
 /\ \E q \in IF On("invalid") THEN {"good","zone","zero","host","length","te","port","both"}
                                  ELSE {"good"} :
      Put(e,"CONNECT." \o q,[p EXCEPT !.req=q,!.requestHere=~On("lag")])
\* 19 hidden. A client can be served that has sent nothing.
Serve(e,p) ==
 /\ ~p.taken /\ p.phase="new" /\ ~p.gone[U] /\ ~stop /\ slots<K
 /\ Put(e,"Serve",[p EXCEPT !.taken=TRUE])
\* 1-4,17 hidden. A zone/future literal can instead get a 400.
Admit(e,p) ==
 /\ p.phase="new" /\ p.taken /\ ~p.gone[U] /\ p.requestHere /\ Allowed(p.req) /\ (~stop \/ Bad("lateAdmit"))
 /\ Put(e,"Admit",[p EXCEPT !.phase="reaching",!.admitted=TRUE])
\* 4,6 visible far side (lookup and ownership hidden). Always a new connection.
Contact(e,p) ==
 /\ Ready(p) /\ p.hop="none"
 /\ \/ /\ Bad("borrow") /\ \E c \in idlePool :
          Put(e,"Borrow",[p EXCEPT !.hop="connected",!.contacted=TRUE,!.conn=c,!.target=e])
    \/ /\ ~Bad("borrow") \/ idlePool={}
       /\ Put(e,"Contact",[p EXCEPT !.hop="trying",
                   !.contacted=TRUE, !.conn=IF Bad("alias") /\ e=2 THEN 1 ELSE @,!.target=IF Bad("wrongTarget") THEN e+1 ELSE e])
\* 4. The commit is one step with the agreement. The offered status or a 200.
Committed(p,c) ==
 IF Bad("always503") \/ Bad("splitCommit") THEN p ELSE
 [p EXCEPT !.phase="open",!.answer="success",!.finals=@+1,!.head="held",!.code=c,
           !.framed2xx=Bad("framed"),!.authLeak=Bad("auth")]
\* 4,6 visible far socket at TCP, failures of lookup and routing hidden. In direct
\* mode this is the moment when the proxy learns of the handshake.
Accept(e,p) ==
 /\ Ready(p) /\ p.hop="trying"
 /\ LET q==[p EXCEPT !.hop=IF Mode="direct" THEN "agreed" ELSE "connected",
                     !.agreed=Mode="direct",!.opened=@ \cup {p.conn}]
    IN Put(e,"Accept",IF Mode="direct" THEN Committed(q,200) ELSE q)
Fail(e,p) ==
 /\ Ready(p) /\ p.hop="trying" /\ On("fail")
 /\ \E c \in {"dns_error","connection_refused","destination_ip_unroutable"} :
      Put(e,c,[p EXCEPT !.cause=c,!.hop="closed"])
\* 6 visible upstream. How TLS fails names the type: an alert, a certificate that is
\* rejected, or anything else. After the handshake no certificate is judged.
TLSName(b) == CASE Bad("tlsName") -> "connection_refused"
                [] Bad("tlsAlert") /\ b="alert" -> "tls_protocol_error"
                [] b="alert" -> "tls_alert_received"
                [] b="certificate" -> "tls_certificate_error"
                [] OTHER -> "tls_protocol_error"
TLSFail(e,p) ==
 /\ Ready(p) /\ Link#"plain" /\ On("fail")
 /\ p.hop="trying" \/ (p.hop \in {"connected","asked"} /\ p.reply \in {"-","interim"} /\ p.wire="-")
 /\ \E b \in {"alert","other"} \cup (IF p.hop="trying" THEN {"certificate"} ELSE {}) :
      Put(e,"TLS." \o b,[p EXCEPT !.broke=b,!.cause=TLSName(b),!.hop="closed"])
\* 6 hidden. Silence can also just stutter.
Ignore(e,p) ==
 /\ Ready(p) /\ p.hop="trying" /\ On("ignore") /\ ~p.ignored
 /\ Put(e,"Ignore",[p EXCEPT !.ignored=TRUE])
\* 4-7,9,12,14. Progress assumes delivery or loss. lag separates sending
\* from arrival. A token result is external, even on a retry.
Deliver(e,p) ==
 /\ On("lag")
 /\ \/ (p.req#"-" /\ ~p.gone[U] /\ ~p.requestHere /\ Put(e,"RequestHere",[p EXCEPT !.requestHere=TRUE]))
    \/ (p.wire#"-" /\ ~p.wireHere /\ ~p.gone[D] /\ Put(e,"WireHere",[p EXCEPT !.wireHere=TRUE]))
    \/ \E d \in Dirs : /\ ~p.gone[d]
                       /\ IF d=U THEN p.requestHere ELSE p.hop="agreed" \/ p.wireHere
                       /\ \/ (p.here[d]<Len(p.sent[d]) /\ Put(e,"Here" \o d,[p EXCEPT !.here[d]=@+1]))
                          \/ (p.ended[d] /\ ~p.finHere[d] /\ p.here[d]=Len(p.sent[d])
                              /\ Put(e,"FinHere" \o d,[p EXCEPT !.finHere[d]=TRUE]))
TokenResult(e,p) ==
 /\ Ready(p) /\ Mode="upstream" /\ ~p.tokenReady /\ (p.hop="connected" \/ p.reply="challenge")
 /\ \E ok \in BOOLEAN : Put(e,IF ok THEN "Token" ELSE "TokenFail",
      [p EXCEPT !.tokenReady=TRUE,!.cause=IF ok THEN "-" ELSE "token"])
\* 7,18 hidden close of first hop. TCP close visible if FIN/RST.
Replace(e,p) ==
 /\ Reach(p) /\ p.asks=1 /\ ~p.gone[U] /\ ~p.retry /\ p.cause \in {"-","connection_terminated"}
 /\ (p.reply="challenge" \/ (Bad("lostRetry") /\ p.cause="connection_terminated"))
 /\ Put(e,"Replace",[p EXCEPT !.hop="none",!.conn=e+N,!.retry=TRUE,!.clean=FALSE,
    !.cause="-",!.partial=FALSE,!.reply="-",!.wire="-",!.persistent=FALSE,!.expired="-",
    !.gone[D]=FALSE,!.noticed[D]=FALSE,!.reset[D]=FALSE,!.ignored=FALSE])
\* 7 visible upstream. Challenge allows decline, replacement or a clean retry.
Ask(e,p) ==
 /\ Ready(p) /\ Mode="upstream" /\ p.tokenReady
 /\ (p.hop="connected" \/ (p.asks=1 /\ p.reply="challenge" /\ p.clean /\ p.persistent))
 /\ \E t \in {IF p.asks=0 /\ Bad("bare") THEN "-" ELSE IF p.asks=0 \/ Bad("oldToken") THEN "a" ELSE "b"} :
    \E part \in IF On("partial") THEN BOOLEAN ELSE {FALSE} :
    Put(e,(IF part THEN "Begin." ELSE "Ask.") \o t,[p EXCEPT !.asks=@+1,!.partial=part,!.token=t,!.hop="asked",!.reply="-",
       !.reuseOK=p.asks=0 \/ (t#p.token /\ (p.retry \/ (p.clean /\ p.persistent))),
       !.clean=FALSE,!.persistent=FALSE,!.wire="-"])
\* 6,7. Completion of a blocked write by TCP. No R and no peer WF.
TakeRest(e,p) ==
 /\ Ready(p) /\ p.partial
 /\ Put(e,"TakeRest",[p EXCEPT !.partial=FALSE])
\* 5 visible upstream. A part is a representative incomplete header octet.
Headers == {"200"} \cup (IF On("headers") THEN {"200cl","200te","204","10te","invalid","101","103","103te","10-103te","103bad","407bad","403bad","200bad","part"} ELSE {})
           \cup (IF On("challenge") THEN {"407","407close"} ELSE {})
           \cup (IF On("body") THEN {"403","403close"} ELSE {})
SendReply(e,p) ==
 /\ Ready(p) /\ ~p.partial /\ p.hop="asked" /\ p.wire="-" /\ p.reply \in {"-","interim"}
 /\ \E h \in Headers : Put(e,"Send." \o h,[p EXCEPT !.wire=h,!.wireHere=~On("lag")])
\* 5. Check bad lengths before interim status. Only 2xx ignores them.
Class(h) == CASE h \in {"101","invalid","10te","10-103te"} -> "unusable"
              [] h \in {"103","103te"} -> "interim"
              [] h \in {"200","200cl","200te","204","200bad"} -> "agreement"
              [] h="103bad" /\ Bad("badInterim") -> "interim"
              [] h \in {"103bad","407bad","403bad"} -> "unusable"
              [] h \in {"407","407close"} -> "challenge"
              [] OTHER -> "refusal"
\* 5,6 hidden read. pulse distinguishes repeated arrivals for the R premise.
ReadReply(e,p) ==
 /\ Ready(p) /\ p.wire \notin {"-","rest"} /\ p.wireHere
 /\ LET h==p.wire
        k==IF h="part" THEN p.reply ELSE Class(h)
        q==[p EXCEPT !.wire="-",!.reply=k,!.pulse=~@,
       !.challenge=@ \/ (p.asks=1 /\ k="challenge"),
       !.timer=IF (Bad("restart") /\ k="challenge") \/ (Bad("restartByte") /\ k="interim") THEN 0 ELSE @,
       !.tokenReady=IF k="challenge" /\ p.asks=1 THEN ~On("tokensWait") ELSE @,
       !.persistent=h \in {"407","403"},!.agreed=k="agreement",!.lengthHint=h="200cl",!.offered=IF h="204" THEN 204 ELSE 200,
       !.hop=IF k="agreement" THEN "agreed" ELSE @,
       !.cause=IF k="unusable" THEN "http_protocol_error" ELSE @]
    IN \E c \in {200,q.offered} : Put(e,"Read." \o h,IF k="agreement" THEN Committed(q,c) ELSE q)
\* 7 hidden read to end, including any body.
ReadChallenge(e,p) ==
 /\ Ready(p) /\ p.reply="challenge" /\ ~p.clean /\ p.wire="rest" /\ p.wireHere
 /\ Put(e,"ReadChallenge",[p EXCEPT !.clean=TRUE,!.wire="-"])
\* 7. The rest may never arrive. A challenge can be declined or replaced.
ChallengeBody(e,p) ==
 /\ Ready(p) /\ p.reply="challenge" /\ ~p.clean /\ p.wire="-"
 /\ Put(e,"ChallengeBody",[p EXCEPT !.wire="rest",!.wireHere=~On("lag")])
Causes == {"dns_error","connection_refused","destination_ip_unroutable","dns_timeout",
 "connection_timeout","tls_protocol_error","tls_certificate_error","tls_alert_received",
 "connection_terminated","http_protocol_error","connection_read_timeout","407","setup","token"}
TLSCauses == {"tls_protocol_error","tls_certificate_error","tls_alert_received"}
Status(c) == CASE c \in {"dns_timeout","connection_timeout","connection_read_timeout","setup"} -> 504
               [] c="stop" -> 503 [] c="token" -> 0 [] OTHER -> 502
Options(p) ==
 IF p.phase="new" THEN
    (IF p.requestHere /\ (~Valid(p.req) \/ p.req="zone")
     THEN {IF p.req="port" THEN "403" ELSE "400"} ELSE {})
     \cup (IF stop /\ p.requestHere THEN {"stop"} ELSE {})

 ELSE IF ~Reach(p) THEN {} ELSE
    \* 6. The first cause counts. A later one can only come in the same instant.
    (IF p.cause#"-" /\ ~(p.cause="token" /\ p.challenge) THEN {p.cause} ELSE {})
    \* 7. A challenge is a cause only when the second CONNECT met one, or when no
    \* token may be had for it.
    \cup (IF (p.reply="challenge" /\ (p.asks=2 \/ Bad("decline")))
              \/ (p.challenge /\ p.cause="token")
              \/ (Bad("setup407") /\ p.challenge /\ p.cause="setup") THEN {"407"} ELSE {})
    \cup (IF p.reply="refusal" THEN {"remote"} ELSE {})
    \cup (IF (Bad("stopDrop") /\ stop) \/ (Bad("always503") /\ p.agreed) THEN {"stop"} ELSE {})
    \cup (IF On("tokenFail") /\ Mode="upstream" /\ p.hop="connected" /\ p.asks=0 /\ p.cause="-" THEN {"token"} ELSE {})
Keepable(p) == p.hop="asked" /\ p.clean /\ p.persistent /\ ~p.gone[D] /\ p.reply \in {"challenge","refusal"}
\* 6-9 hidden decision. A local refusal has one representative part.
Refuse(e,p) ==
 /\ p.taken /\ ~(Bad("thirdWait") /\ p.asks=2 /\ p.reply="challenge")
 /\ ~p.gone[U] /\ ~(Bad("lostBefore") /\ p.asks=0 /\ p.gone[D])
 /\ \E c \in Options(p), f \in IF On("framing") THEN {"close","chunks","length"} ELSE {"close"} :
    LET remote==c="remote"
        code==CASE c="400" -> 400 [] c \in {"remote","403"} -> 403 [] OTHER -> Status(c)
    IN Put(e,"Refuse." \o c,[p EXCEPT !.phase="refusing",!.finals=@+1,
         !.answer="refusal",!.causeAtAnswer=c,!.code=IF Bad("rewrite") /\ remote THEN 502 ELSE code,!.error=c,!.remote=remote,
         !.says=IF ~remote THEN "error" ELSE IF Bad("mute") THEN "-" ELSE "received",
         !.framing=f,!.body=IF remote THEN (IF p.gone[D] THEN "cut" ELSE "arriving") ELSE "whole",
         !.bodyHeld=TRUE,!.wire="-",!.expired="-",!.dropped[U]=TRUE,
         !.hop=IF remote \/ Keepable(p) THEN @ ELSE "closed"])

\* 9 visible upstream body part or final delimiter, including a close delimiter.
\* Body reads are separate. Only one such part can be waiting on the wire here.
SendBody(e,p) ==
 /\ Ref(p) /\ p.body="arriving" /\ p.wire="-" /\ ~p.gone[D] /\ p.expired="-"
 /\ \E b \in IF Len(p.content)<M THEN {"piece","end","cut"} ELSE {"end","cut"} :
      Put(e,"Body." \o b,[p EXCEPT !.wire=b,!.wireHere=~On("lag")])
\* 9 hidden.
ReadBody(e,p) ==
 /\ Ref(p) /\ p.body="arriving" /\ ~p.bodyHeld /\ p.wire#"-" /\ p.wireHere /\ p.expired="-"
 /\ Put(e,"ReadBody",[p EXCEPT !.wire="-", !.bodyHeld=p.wire#"cut",
       !.content=IF p.wire="piece" THEN Append(@,Len(@)+1) ELSE @,
       !.clean=p.wire="end",!.body=CASE p.wire="end" -> "whole"
                                    [] p.wire="cut" -> "cut" [] OTHER -> @])
\* 8,9 visible client. The last delimiter is a separate part.
PassRefusal(e,p) ==
 /\ Ref(p) /\ ~p.gone[U] /\ p.room[D] /\ p.bodyHeld /\ p.expired \in {"-","bodyWait"}
 /\ (p.body#"cut" \/ (Bad("lastChunk") /\ p.framing="chunks" /\ p.gone[D] /\ p.content# <<>>))
 /\ \E r \in Choice :
      \* 8,9,18. Last pass starts F. Only a clean hop may be kept.
      \E keep \in IF p.body="whole" /\ Keepable(p) THEN BOOLEAN ELSE {FALSE} :
      Put(e,"PassRefusal",[p EXCEPT !.room[D]=r,!.bodyHeld=FALSE,!.out=p.content,
         \* 9. A successful boundary pass cancels expiry. The next
         \* held part (or the final drain) gets a fresh F.
         !.phase=IF p.body="whole" THEN "draining" ELSE @,
         !.expired=IF Bad("staleF") THEN @ ELSE "-",
         !.drainTo=IF p.body="whole" THEN D ELSE @,
         !.hop=IF p.body#"whole" THEN @ ELSE IF keep THEN "kept" ELSE "closed",
         !.marked=(p.body="whole" /\ p.framing#"close") \/ p.body="cut"])
\* 4 visible client. The success header is atomic in this projection.
PassHead(e,p) ==
 /\ ~Bad("skipHead")
 /\ (Open(p) \/ (Drain(p) /\ p.drainTo=D)) /\ p.head="held" /\ p.room[D] /\ ~p.gone[U]
 /\ \E r \in Choice : Put(e,"PassHead",[p EXCEPT !.head="passed",!.unacked[D]=TRUE,!.known[D]=FALSE,!.room[D]=r,
        !.writeEpoch[D]=~@])
\* 10-14 visible sender. A banner may queue behind a still unread agreement.
Stream(p,d) ==
 IF d=U THEN p.req#"-" /\ p.clientOpen
 ELSE p.hop="agreed" \/ p.wire \in {"200","200cl","200te","204","200bad"}
Send(e,p,d) ==
 /\ Stream(p,d) /\ ~p.ended[d] /\ ~p.reset[d] /\ ~p.gone[d]
 /\ Len(p.sent[d])<M /\ (On(d) \/ (On("pair") /\ d=U))
 /\ Put(e,"Send" \o d,[p EXCEPT !.here[d]=IF On("lag") THEN @ ELSE @+1,!.sent[d]=Append(@,<<e,d,Len(@)+1>>)])
End(e,p,d) ==
 /\ On("ends") /\ Stream(p,d) /\ ~p.ended[d] /\ ~p.gone[d] /\ ~p.reset[d]
 /\ Put(e,"End" \o d,[p EXCEPT !.ended[d]=TRUE,!.finHere[d]=~On("lag")])
\* 6 visible upstream. Ends before a final answer are not stream FINs.
NoAnswer(e,p) ==
 /\ Mode="upstream" /\ Ready(p) /\ p.hop \in {"connected","asked"} /\ p.wire="-" /\ p.reply \in {"-","interim"} /\ On("fail")
 /\ Put(e,"NoAnswer",[p EXCEPT !.cause="connection_terminated",!.hop="closed"])
\* 11 visible destination. Transport delivery precedes or coincides with a read.
Arrive(e,p,d) ==
 /\ On("arrival") /\ ~p.gone[Other(d)] /\ ~p.reset[Other(d)] /\ p.finish[d]#"rst"
 /\ Len(p.seen[d])<Len(p.passed[d])
 /\ Put(e,"Arrive" \o d,[p EXCEPT !.seen[d]=Append(@,p.passed[d][Len(@)+1])])
ArriveEnd(e,p,d) ==
 /\ On("arrival") /\ ~p.gone[Other(d)] /\ ~p.reset[Other(d)] /\ p.finish[d]="fin"
 /\ p.passed[d]=p.seen[d] /\ ~p.endSeen[d]
 /\ Put(e,"ArriveEnd" \o d,[p EXCEPT !.endSeen[d]=TRUE])
\* 12 visible in test program. Independent of TCP room.
ReadToggle(e,p,d) ==
 /\ On("reader") /\ Stream(p,Other(d)) /\ ~p.gone[Other(d)]
 /\ Put(e,(IF p.reading[d] THEN "Pause" ELSE "Read") \o d,[p EXCEPT !.reading[d]=~@])
\* 12 hidden transport event. Room persists until used or released.
Room(e,p,d) ==
 /\ p.expired#"bodyWait" /\ (~Timed(p) \/ Bad("lateRoom")) /\ ~p.room[d] /\ ~p.gone[Other(d)] /\ (Pending(p,d) \/ (d=D /\ p.bodyHeld) \/ On("room"))
 /\ Put(e,"Room" \o d,[p EXCEPT !.room[d]=TRUE,!.late[d]=@ \/ Timed(p)])
\* 10,12,13 hidden. FIN is read separately and consumes no B slot.
CanRead(p,d) == (Open(p) /\ ~Either(p.gone) /\ ~TLS(p))
                \/ (d=U /\ (Reach(p) \/ (p.phase="new" /\ p.taken)) /\ p.requestHere /\ ~p.gone[U] /\ On("early"))
Receive(e,p,d) ==
 /\ CanRead(p,d) /\ Len(p.received[d])<p.here[d]
 /\ (Held(p,d)<B \/ Bad("unbounded"))
 /\ Put(e,"Receive" \o d,[p EXCEPT !.received[d]=Append(@,p.sent[d][Len(@)+1]),
        !.idleEpoch=IF Open(p) THEN ~@ ELSE @,
        !.writeEpoch[Other(d)]=IF Bad("shared") /\ T /\ Held(p,Other(d))>0 /\ ~p.room[Other(d)] THEN ~@ ELSE @])
ReadEnd(e,p,d) ==
 /\ ~(d=D /\ Link="tls12") /\ ~Bad("skipEnd")
 /\ CanRead(p,d) /\ p.finHere[d] /\ ~p.endRead[d] /\ p.received[d]=p.sent[d]
 /\ Put(e,"ReadEnd" \o d,[p EXCEPT !.endRead[d]=TRUE])
\* 11,12,15 visible destination. Each operation moves one byte.
Pass(e,p,d) ==
 /\ (Open(p) \/ (Drain(p) /\ p.drainTo=d)
      \/ (Bad("early") /\ d=U /\ p.hop="asked"))
 /\ Held(p,d)>0 /\ p.room[d] /\ ~p.gone[Other(d)] /\ (d=U \/ p.head="passed")
 /\ ~(d=U /\ TLS(p))
 /\ ~(Bad("starve") /\ d=D)
 /\ ~(Bad("oneLoop") /\ Held(p,Other(d))>0 /\ ~p.room[Other(d)])
 /\ ~(Bad("global") /\ e=2 /\ Held(x[1],U)>0 /\ ~x[1].room[U])
 /\ \E r \in Choice :
    LET i==Len(p.passed[d])+1
        b==IF Bad("mix") /\ e=2 /\ Len(x[1].received[d])>=i
           THEN x[1].received[d][i] ELSE p.received[d][i]
    IN Put(e,"Pass" \o d,[p EXCEPT !.passed[d]=Append(@,b),!.unacked[d]=TRUE,!.known[d]=FALSE,!.room[d]=r,
       !.idleEpoch=IF Open(p) THEN ~@ ELSE @,!.writeEpoch[d]=~@])
\* 14 visible destination FIN or close_notify.
PassEnd(e,p,d) ==
 /\ Open(p) /\ ~Either(p.gone) /\ p.endRead[d] /\ ~p.endPassed[d] /\ ~Pending(p,d)
 /\ ~(d=U /\ Link="tls12") /\ (~TLS(p) \/ p.hop="closed")
 /\ Put(e,"PassEnd" \o d,[p EXCEPT !.endPassed[d]=TRUE,!.finish[d]="fin",
          \* 14. Downstream TLS 1.2 end starts the client drain now.
          !.why=IF TLS(p) THEN Set(p,"completed") ELSE @,
          !.phase=IF TLS(p) THEN "draining" ELSE @,!.drainTo=IF TLS(p) THEN D ELSE @,
                                  !.idleEpoch=IF Bad("finIdle") /\ T THEN ~@ ELSE @])
\* 14. The TLS 1.2 end, reply, upload discard and close are atomic.
\* In an upstream drain the client is already gone. DrainEnd may
\* already have sent our close_notify, in which case finish stays fin.
TLSReply(e,p) ==
 /\ Link="tls12" /\ p.hop="agreed" /\ ~p.gone[D]
 /\ (Open(p) \/ (Drain(p) /\ p.drainTo=U /\ p.finish[U]#"rst"))
 /\ p.finHere[D] /\ ~p.endRead[D] /\ p.received[D]=p.sent[D]
 /\ Put(e,"TLSReply",[p EXCEPT !.endRead[D]=TRUE,
        !.hop=IF Bad("splitTLS") THEN @ ELSE "closed",!.finish[U]="fin",
        !.dropped[U]=~(Bad("drainTLS") /\ Drain(p))])
\* 15 visible at sender. Bare TLS FIN has the same report as a reset.
Connected(p,s) == IF s=U THEN p.clientOpen ELSE p.hop \in {"asked","connected","agreed"}
Reset(e,p,s) ==
 /\ On("reset") /\ Connected(p,s) /\ ~p.reset[s] /\ ~p.gone[s]
 /\ Put(e,"Reset" \o s,[p EXCEPT !.reset[s]=TRUE])
\* 6,7,9,15. Only a reply read on the current request counts.
ReadException(p) == p.reply \in {"challenge","refusal"}
             \/ (Bad("unread") /\ p.wire \in {"407","407close","403","403close"})
Left(s) == IF (s=U)#Bad("swapAbort") THEN "client_aborted" ELSE "remote_aborted"
Abort(e,p,s) ==
 /\ (On("abort") \/ p.reset[s]) /\ Connected(p,s) /\ ~p.gone[s]
 /\ LET open==Open(p) /\ ~Both(p.endPassed)  \* 14. Both ends passed on is the end.
        begin==open /\ Connected(p,Other(s))
    IN Put(e,"Abort" \o s,[p EXCEPT !.gone[s]=TRUE,
        !.lostOpen=@ \/ Open(p),
        !.why=IF open THEN Set(p,Left(s)) ELSE @,!.abortDrain=@ \/ begin,
        !.phase=IF begin THEN "draining" ELSE @,!.drainTo=IF begin THEN s ELSE @,
        !.cause=IF s=D /\ Reach(p) /\ p.cause="-" /\ ~ReadException(p)
                THEN "connection_terminated" ELSE @,
        !.body=IF Ref(p) /\ s=D /\ p.body="arriving" THEN "cut" ELSE @,
        !.expired=IF s=D /\ Ref(p) /\ p.body="arriving" THEN "-" ELSE @])
\* 15. No clock or phase change at Notice.
Notice(e,p,s) ==
 /\ p.gone[s] /\ ~p.noticed[s]
 /\ ~(Bad("miss") /\ Held(p,s)=B)
 /\ Put(e,"Notice" \o s,[p EXCEPT !.noticed[s]=TRUE,
        !.clientOpen=IF s=U THEN FALSE ELSE @,!.hop=IF s=D THEN "closed" ELSE @,
        !.dropped[Other(s)]=TRUE,!.head=IF s=U /\ @="held" THEN "none" ELSE @])
\* 15 hidden acknowledgement, including the header. It need not mean a read, but
\* the bytes have arrived.
Ack(e,p,d) ==
 /\ (On("arrival") => p.seen[d]=p.passed[d])
 /\ (On("ack") \/ Drain(p) \/ Timed(p)) /\ p.unacked[d] /\ ~p.gone[Other(d)] /\ Connected(p,Other(d))
 /\ Put(e,"Ack" \o d,[p EXCEPT !.unacked[d]=FALSE])
\* 15,16 hidden. The proxy asks its TCP. It may never be able to.
Know(e,p,d) ==
 /\ (On("ack") \/ Drain(p) \/ Timed(p)) /\ ~p.unacked[d] /\ ~p.known[d] /\ ~p.gone[Other(d)] /\ Connected(p,Other(d))
 /\ Put(e,"Know" \o d,[p EXCEPT !.known[d]=TRUE])
\* 15,16. Nothing is in the way of a reset of the side that gets d.
Asked(p,d) == p.known[d] /\ ~p.gone[Other(d)] /\ Connected(p,Other(d))
Clear(p,d) == Asked(p,d) /\ ~Pending(p,d)
\* 8,14,15 visible living socket. A refusal ends with FIN. A cut tunnel ends with a
\* reset, also after an end that was passed on earlier, and only once everything
\* passed on there is acknowledged. On a TLS link "rst" means no close_notify.
DrainEnd(e,p,d) ==
 /\ ~(Bad("awaitClient") /\ p.answer="refusal" /\ ~p.endRead[U])
 /\ Drain(p) /\ p.drainTo=d /\ ~Pending(p,d) /\ ~p.gone[Other(d)]
 /\ IF p.abortDrain /\ ~Bad("cutEnd")
    THEN p.finish[d]#"rst" /\ Connected(p,Other(d)) /\ (p.known[d] \/ Bad("rashReset"))
    ELSE p.finish[d]="-"
 /\ LET f==IF p.abortDrain /\ ~Bad("cutEnd") THEN "rst" ELSE "fin"
    IN Put(e,"DrainEnd." \o f,[p EXCEPT !.finish[d]=f,!.marked=@ \/ p.answer="refusal"])
\* 16 visible. After T each side is reset for itself, as soon as the proxy knows
\* that everything passed on there has been acknowledged.
\* 12. What found no room at T is discarded in the same step.
SafeReset(e,p,d) ==
 /\ Timed(p) /\ (Pending(p,d) => ~p.room[d]) /\ (p.known[d] \/ p.waited)
 /\ ~p.gone[Other(d)] /\ Connected(p,Other(d))
 /\ Put(e,"SafeReset" \o d,[p EXCEPT !.finish[d]="rst",!.dropped[d]=TRUE,
        !.head=IF d=D /\ @="held" THEN "none" ELSE @,!.tried[d]=@ \/ Pending(p,d),
        !.clientOpen=IF d=D THEN FALSE ELSE @,!.hop=IF d=U THEN "closed" ELSE @])
\* 8,14,15 hidden read and discard. Leave tunnel histories intact.
Discard(e,p) ==
 /\ (Drain(p) \/ (Open(p) /\ TLS(p) /\ p.hop="closed"))
 /\ LET d==IF Drain(p) THEN Other(p.drainTo) ELSE U IN
    /\ ~p.endRead[d] /\ ~p.gone[d] /\ Connected(p,d)
    /\ (p.here[d]>Len(p.received[d]) \/ (p.finHere[d] /\ ~(d=D /\ Link="tls12")))
    /\ Put(e,"Discard",[p EXCEPT !.dropped[d]=TRUE,
          !.endRead[d]=p.finHere[d] /\ Len(p.sent[d])=Len(p.received[d]),
          !.received[d]=IF Len(@)<p.here[d] THEN Append(@,p.sent[d][Len(@)+1]) ELSE @])

\* 6,9,15,16 hidden clock expiries. Running is derived, no wall-clock ticks.
ConnectRun(p) == Ready(p) /\ p.hop="trying"
WaitRun(p) == R /\ p.expired="-" /\
  ((Ready(p) /\ ~p.partial /\ p.hop="asked" /\ (p.reply \in {"-","interim"} \/ (p.reply="challenge" /\ ~p.clean)))
   \/ (Ref(p) /\ p.body="arriving" /\ ~p.bodyHeld))
BodyRun(p) == Ref(p) /\ p.bodyHeld /\ p.body#"cut" /\ p.expired="-"
\* 15. F is no reason to wait once the reset is possible.
DrainRun(p) == Drain(p) /\ p.expired="-"
 /\ (p.abortDrain => ~Clear(p,p.drainTo) \/ Bad("lazyReset") \/ Bad("cutEnd"))
 /\ ~(Bad("awaitClient") /\ p.answer="refusal" /\ ~p.endRead[U])
IdleRun(p) == T /\ Open(p) /\ ~Both(p.endPassed) /\ ~Either(p.gone) /\ ~Timed(p)
WriteRun(p,d) == IdleRun(p) /\ Pending(p,d)
ExpireConnect(e,p) ==
 /\ ConnectRun(p)
 /\ \E c \in {"dns_timeout","connection_timeout"} :
     Put(e,"C." \o c,[p EXCEPT !.expired="connect",!.cause=c])
ExpireWait(e,p) ==
 /\ WaitRun(p)
 /\ Put(e,"R",[p EXCEPT !.expired="answerWait",
     !.cause=IF Reach(p) /\ p.reply#"challenge" THEN "connection_read_timeout" ELSE @,
     !.body=IF Ref(p) THEN "cut" ELSE @])
ExpireBody(e,p) ==
 /\ BodyRun(p)
 /\ Put(e,"Fbody",[p EXCEPT !.expired="bodyWait"])
ExpireDrain(e,p) ==
 /\ DrainRun(p)
 /\ Put(e,"Fdrain",[p EXCEPT !.expired="drain"])
\* 16. At T the reset still waits for acknowledgements, for F at most.
ExpireCut(e,p) ==
 /\ Timed(p) /\ ~p.waited /\ (Bad("lazyReset") \/ \A d \in Dirs : ~Clear(p,d) /\ ~(Asked(p,d) /\ ~p.room[d]))
 /\ Put(e,"Fcut",[p EXCEPT !.waited=TRUE])
\* 6. S runs from the admission through every phase, whatever arrives, and stops
\* only when the outcome is settled: the far side has agreed, refused or challenged
\* the second CONNECT, or another cause has come.
Settled(p) == p.reply="refusal" \/ p.cause#"-" \/ (p.asks=2 /\ p.reply="challenge")
Second(e,p) ==
 /\ S /\ Reach(p) /\ ~Settled(p) /\ p.timer<Steps
 /\ Put(e,"Second",[p EXCEPT !.timer=@+1,!.age=@+1])
SetupRun(p) == S /\ Reach(p) /\ ~Settled(p) /\ p.timer=Steps
 /\ ~(Bad("setupGap") /\ (p.partial \/ p.hop="connected"))
ExpireSetup(e,p) ==
 /\ SetupRun(p)
 /\ Put(e,"S",[p EXCEPT !.expired="setup",!.cause="setup"])
ExpireIdle(e,p) ==
 /\ IdleRun(p)
 /\ Put(e,"Idle",[p EXCEPT !.expired="idle",!.why=Set(p,IF Bad("swapClock") THEN "write_timeout" ELSE "idle_timeout")])
ExpireWrite(e,p,d) ==
 /\ WriteRun(p,d)
 /\ Put(e,"Write" \o d,[p EXCEPT !.expired="write" \o d,!.why=Set(p,"write_timeout")])
GiveUp(p) == Ref(p) /\ (p.body="cut" \/ (p.expired="bodyWait" /\ ~p.room[D]))
Drained(p) == Drain(p) /\ (p.finish[p.drainTo]="rst"
    \/ (p.finish[p.drainTo]="fin" /\ (~p.abortDrain \/ Bad("cutEnd") \/ ~Connected(p,Other(p.drainTo)))
        /\ (p.endRead[Other(p.drainTo)] \/ p.gone[Other(p.drainTo)])))
\* 8,9,12,14-16. An expiry cannot erase writable output. Failed
\* non-blocking attempts at the remaining suffix are folded into Close.
Due(p) == Timed(p) \/ p.expired \in {"drain","bodyWait"}
Owes(p,d) == ~p.gone[Other(d)] /\ (Pending(p,d) \/ (d=D /\ p.bodyHeld))
EndReason(p) ==
 \/ Timed(p) \/ p.expired="drain" \/ GiveUp(p) \/ Drained(p)
 \/ (p.noticed[U] /\ (p.answer#"success" \/ Both(p.gone) \/ (Drain(p) /\ p.drainTo=D)
                      \/ (Open(p) /\ p.hop="closed")))
 \/ (p.noticed[D] /\ Drain(p) /\ p.drainTo=U)
 \/ (Open(p) /\ Both(p.endPassed))
 \/ (stop /\ p.phase="new")
 \/ (Bad("age") /\ Open(p) /\ Both([d \in Dirs |-> p.passed[d]# <<>>]))
 \/ (Bad("firstFin") /\ Open(p) /\ Either(p.endRead))
 \/ (Bad("clStop") /\ Open(p) /\ p.lengthHint /\ Len(p.passed[D])=1)
 \/ (Bad("silent") /\ Reach(p) /\ p.expired="answerWait")
 \/ (Bad("oldDeath") /\ p.retry /\ p.asks=2)
\* 14-17. At D nothing waits, so an unacknowledged byte may be lost there.
CloseKind(p,d) ==
 IF Tunnelled(p) /\ ~Whole(p) /\ ~p.gone[Other(d)] /\ Connected(p,Other(d)) /\ ~Bad("cutEnd")
    THEN {IF (Bad("drainD") /\ Dead /\ Drain(p)) \/ (Bad("dFin") /\ Dead) \/ (Bad("tFin") /\ Timed(p)) THEN "fin" ELSE "rst"}
 ELSE IF p.finish[d]#"-" \/ p.gone[Other(d)] \/ ~Connected(p,Other(d)) THEN {p.finish[d]}
 ELSE IF d=D /\ Ref(p) /\ p.framing="close" THEN
    IF Bad("cutFin") /\ Dead THEN {"fin"} ELSE {"rst"}
 ELSE IF GiveUp(p) THEN {"fin","rst"} ELSE {"fin"}
Closed(p,a,b,k) ==
 [p EXCEPT !.phase="done",!.clientOpen=FALSE,!.bodyHeld=FALSE,!.partial=FALSE,
   !.head=IF @="held" THEN "none" ELSE @,!.expired="-",!.drainTo="-",
   !.dropped=Pair(TRUE),!.finish[U]=IF k THEN "-" ELSE a,!.finish[D]=IF Bad("goneReset") /\ Ref(p) /\ p.gone[U] THEN "rst" ELSE b,
   !.endPassed[U]=@ \/ (Bad("forceRelay") /\ Timed(p)),
   !.cutClose=Ref(p) /\ ~p.gone[U],
   \* 20. One line for each tunnel, also at D.
   !.why=IF ~Tunnelled(p) THEN @ ELSE Set(p,IF Whole(p) THEN "completed" ELSE "shutdown"),
   !.log=IF ~Tunnelled(p) \/ (Bad("noLog") /\ Dead) THEN @
         ELSE Append(@,<<IF Bad("wrongWhy") THEN "completed" ELSE Set(p,IF Whole(p) THEN "completed" ELSE "shutdown"),
                Len(IF Bad("countHeld") THEN p.received[U] ELSE p.passed[U]),Len(p.passed[D])>>),
   !.marked=@ \/ (p.answer="refusal" /\ p.framing="close" /\ b="fin"),
   !.tried=[d \in Dirs |-> Due(p) /\ ~Dead /\ Owes(p,d) /\ ~p.room[d] /\ ~Bad("noTry")],
   !.hop=IF k \/ @="kept" \/ (Bad("pool") /\ p.agreed) THEN "kept" ELSE "closed"]
Close(e,p) ==
 /\ ~Done(p) /\ ~Dead /\ EndReason(p)
 /\ (\A s \in Dirs : p.gone[s] => p.noticed[s])
 /\ (Due(p) => \A d \in Dirs : Owes(p,d) => ~p.room[d])
 /\ (Timed(p) /\ ~p.waited /\ ~Bad("rashReset") => \A d \in Dirs :
       p.gone[Other(d)] \/ ~Connected(p,Other(d)) \/ p.known[d])
 /\ \E a \in CloseKind(p,U), b \in CloseKind(p,D),
       k \in IF Keepable(p) /\ ~GiveUp(p) /\ p.hop#"closed" THEN BOOLEAN ELSE {FALSE} :
    Put(e,"Close",Closed(p,a,b,k))
\* 17. Expiry is a hidden boundary. Only atomic Exit can follow it.
Signal == /\ On("signal") /\ ~stop /\ ~exited /\ Record("Signal")
          \* With D = 0 the deadline has passed at the signal.
          /\ stop'=TRUE /\ deadline' \in {"running","expired"} /\ UNCHANGED <<x,exited,idlePool,slots>>
ExpireDeadline == /\ deadline="running" /\ Record("D") /\ deadline'="expired"
                  /\ UNCHANGED <<x,stop,exited,idlePool,slots>>
Exit ==
 /\ stop /\ ~exited /\ (Dead \/ (\A e \in E : Done(x[e])))
 /\ ~(Bad("linger") /\ Dead)
 /\ Record("Exit") /\ exited'=TRUE /\ deadline'="off" /\ slots'=0 /\ UNCHANGED stop
 /\ idlePool'=IF Bad("poolLeak") THEN idlePool ELSE {}
 /\ \E a,b \in [E -> {"fin","rst","-"}] :
      /\ \A e \in E : a[e] \in CloseKind(x[e],U) /\ b[e] \in CloseKind(x[e],D)
      /\ x'=[e \in E |-> IF Done(x[e]) THEN x[e] ELSE Closed(x[e],a[e],b[e],FALSE)]
\* Mutations with no matching legal action, visible far request or client bytes.
FaultEvent(e,p) ==
 \/ (Bad("false2xx") /\ Ready(p) /\ p.hop="trying" /\ Put(e,"Commit",Committed(p,200)))
 \/ (Bad("lateRead") /\ p.expired="answerWait" /\ p.wire="200" /\ Reach(p)
     /\ Put(e,"ReadLate",[p EXCEPT !.agreed=TRUE,!.reply="agreement",!.pulse=~@,!.wire="-"]))
 \/ (Bad("loseHead") /\ p.head="held" /\ p.room[D] /\ Put(e,"LoseHead",[p EXCEPT !.head="none"]))
 \/ (Bad("secondRequest") /\ (Ref(p) \/ Drain(p)) /\ Len(p.sent[U])>0 /\ ~p.bodyHeld /\
      Put(e,"ForwardGET",[p EXCEPT !.extra=TRUE]))
 \/ (Bad("inject") /\ p.gone[D] /\ p.head="passed" /\ ~p.gone[U] /\ p.room[D]
     /\ Put(e,"Inject502",[p EXCEPT !.passed[D]=Append(@,<<0,D,1>>)]))
\* 12,15-17. At T or drain F only the final writes, notice and
\* disposal remain. After done, transport can still deliver in order (18).
Local(e,p) ==
 \/ Close(e,p)
 \/ (~Done(p) /\ ~Dead /\
     \/ Notice(e,p,U) \/ Notice(e,p,D) \/ ExpireCut(e,p)
     \/ (Timed(p) /\ \E d \in Dirs : Ack(e,p,d) \/ Know(e,p,d) \/ Room(e,p,d) \/ SafeReset(e,p,d))
     \/ PassHead(e,p) \/ (\E d \in Dirs : Pass(e,p,d)))
 \/ (Live(p) /\
     \/ Deliver(e,p)
     \/ (p.phase="new" /\ (ClientCONNECT(e,p) \/ Serve(e,p) \/ Admit(e,p)))
     \/ (Reach(p) /\ (Contact(e,p) \/ Accept(e,p) \/ Fail(e,p) \/ TLSFail(e,p) \/ Ignore(e,p)
         \/ Ask(e,p) \/ Replace(e,p) \/ SendReply(e,p) \/ ReadReply(e,p) \/ TokenResult(e,p)
         \/ TakeRest(e,p) \/ ChallengeBody(e,p) \/ ReadChallenge(e,p) \/ NoAnswer(e,p)
         \/ ExpireConnect(e,p) \/ Second(e,p) \/ ExpireSetup(e,p)))
     \/ Refuse(e,p) \/ ExpireWait(e,p) \/ FaultEvent(e,p)
     \/ (Ref(p) /\ (SendBody(e,p) \/ ReadBody(e,p) \/ PassRefusal(e,p) \/ ExpireBody(e,p)))
     \/ TLSReply(e,p) \/ Discard(e,p)
     \/ ExpireDrain(e,p) \/ ExpireIdle(e,p)
     \/ \E d \in Dirs : Send(e,p,d) \/ End(e,p,d)
           \/ ReadToggle(e,p,d) \/ Room(e,p,d) \/ Reset(e,p,d) \/ Abort(e,p,d)
           \/ Receive(e,p,d) \/ ReadEnd(e,p,d) \/ PassEnd(e,p,d)
           \/ Ack(e,p,d) \/ Know(e,p,d) \/ DrainEnd(e,p,d) \/ ExpireWrite(e,p,d))
Next == Signal \/ ExpireDeadline \/ Exit \/ \E e \in E :
    Local(e,x[e]) \/ (~Dead /\ \E d \in Dirs : Arrive(e,x[e],d) \/ ArriveEnd(e,x[e],d))
\* A chosen test prefix must finish. This adds no constraint when Path is empty.
Spec == Init /\ [][Next]_v /\ <>(pc=Len(Path))

\* Independent observations. No enabling predicates in prefix or answer tests.
Prefix(a,b) == Len(a)<=Len(b) /\ (\A i \in 1..Len(a) : a[i]=b[i])
Streams == \A e \in E, d \in Dirs : LET p==x[e] IN
 /\ Prefix(p.seen[d],p.passed[d]) /\ Prefix(p.passed[d],p.received[d])
 /\ Prefix(p.received[d],p.sent[d])
 /\ \A i \in 1..Len(p.sent[d]) : p.sent[d][i]= <<e,d,i>>
Admission == \A e \in E : LET p==x[e] IN
 /\ (p.admitted \/ p.contacted => p.req \in {"good","zero","zone"})
 /\ (p.contacted => p.admitted /\ p.target=e)
 /\ (p.answer="refusal" /\ ~p.admitted /\ ~stop => p.code=IF p.req="port" THEN 403 ELSE 400)
Success == \A e \in E : LET p==x[e] IN
 /\ (p.answer="success" => p.agreed /\ p.admitted /\ p.code \in {200,p.offered} /\ ~p.framed2xx)
 /\ (p.head="passed" => p.answer="success") /\ p.finals<=1
Barrier == \A e \in E : LET p==x[e] IN
 /\ (p.passed[U]# <<>> => p.answer="success")
 /\ (p.passed[D]# <<>> \/ p.seen[D]# <<>> => p.head="passed")
Retry == \A e \in E : LET p==x[e] IN
 /\ p.asks<=2 /\ (p.asks=1 => p.token="a") /\ (p.asks=2 => p.challenge /\ p.reuseOK /\ p.token="b") /\ ~p.authLeak
Refusal == \A e \in E : LET p==x[e] IN
 /\ ~p.extra /\ Prefix(p.out,p.content)
 /\ (p.marked => (p.body="whole" /\ ~p.bodyHeld /\ ~p.cutClose /\ p.out=p.content))
 /\ (p.remote => p.code=403 /\ p.reply="refusal")
 /\ (p.cutClose /\ p.framing="close" => p.finish[D]="rst")
 /\ (p.remote /\ p.framing="close" /\ p.finish[D]="fin" =>
        p.body="whole" /\ p.out=p.content)
 /\ (p.answer="refusal" /\ p.admitted /\ ~p.remote =>
      \* 17. An admitted request is never refused because of the signal.
      /\ p.error \in Causes
      /\ (p.error="407" => p.challenge /\ (p.asks=2 \/ p.cause="token"))
      \* 6. Nothing else is named once S has passed without an outcome.
      /\ (p.cause="setup" => p.error="setup")
      /\ (p.error \notin {"407","token"} => p.error=p.cause)
      /\ (p.broke="-" => p.error \notin TLSCauses)
      /\ (p.broke="alert" => p.error="tls_alert_received")
      /\ (p.broke="certificate" => p.error="tls_certificate_error")
      /\ (p.broke="other" => p.error="tls_protocol_error")
      /\ (p.error \in {"dns_timeout","connection_timeout","connection_read_timeout","setup"} => p.code=504)
      /\ (p.error \in Causes \ {"dns_timeout","connection_timeout","connection_read_timeout","setup","token"} => p.code=502)
      /\ (p.error="setup" => S) /\ (p.error="token" => ~p.challenge))
 \* 9. The field tells the proxy's own refusals from the others.
 /\ (p.answer="refusal" => p.says=IF p.remote THEN "received" ELSE "error")
\* 13. One refusal content slot. Headers do not count.
Buffer == \A e \in E, d \in Dirs : LET p==x[e] IN
 Held(p,d)+(IF d=D /\ p.bodyHeld /\ p.out#p.content THEN 1 ELSE 0)<=B
Ends == \A e \in E, d \in Dirs : LET p==x[e] IN
 /\ (TLS(p) => p.hop="closed" /\ p.dropped[U] /\ p.finish[U]="fin")
 /\ (p.endPassed[d] => p.endRead[d] /\ p.passed[d]=p.received[d])
 /\ (Open(p) /\ p.finish[d]="fin" => p.endPassed[d] \/ (TLS(p) /\ d=U /\ p.hop="closed"))
 /\ (Open(p) /\ p.finish[d]="rst" => Timed(p) /\ ~Connected(p,Other(d)))
 /\ (p.endSeen[d] => p.seen[d]=p.passed[d])
 /\ (p.link="tls12" /\ Open(p) /\ p.finish[U]="fin" => p.endRead[D])
Pool == \A e \in E : LET p==x[e] IN
 /\ (p.hop="kept" => p.persistent /\ p.clean /\ p.reply \in {"challenge","refusal"} /\ ~p.agreed)
 /\ (Done(p) => ~p.clientOpen /\ p.hop \in {"closed","kept"} /\ ~p.bodyHeld
     /\ p.head#"held" /\ p.expired="-" /\ Both(p.dropped) /\ ~ENABLED Local(e,p))
 /\ (p.hop \in {"trying","connected","asked","agreed"} =>
      \A j \in E \ {e} : p.conn#x[j].conn)
\* 19. Counted from the connections, whatever the proxy counts.
Full == K=0 \/ Cardinality(Serving)<=K
\* 6. True time, whatever the proxy's clock says.
Deadline == \A e \in E : x[e].age<=Steps
\* 20. One line, with the bytes passed on and the first cause.
Logged == \A e \in E : LET p==x[e] IN
 /\ Len(p.log)=(IF Done(p) /\ Tunnelled(p) THEN 1 ELSE 0)
 /\ (p.log# <<>> => p.log[1]= <<p.why,Len(p.passed[U]),Len(p.passed[D])>>)
Process == exited => stop /\ idlePool={} /\ deadline="off" /\ (\A e \in E : Done(x[e]))
\* Observe consecutive states. At the boundary a forced close cannot fake a
\* normal second half-close or erase an expired clock from its history.
OrderStep == \A e \in E : LET p==x[e] q==x'[e] IN
 \* 20. The first cause, from the history and not from the log.
 /\ (~Done(p) /\ Done(q) /\ Tunnelled(p) =>
      /\ (q.why="completed" <=> Both(p.endPassed) \/ (p.link="tls12" /\ p.endPassed[D] /\ ~p.abortDrain))
      /\ (q.why \in {"client_aborted","remote_aborted"} => p.lostOpen) /\ (q.why="shutdown" => Dead)
      /\ (q.why \in {"idle_timeout","write_timeout"} => Timed(p) \/ (Dead /\ T)))
 /\ (p.why#"-" => q.why=p.why)
 /\ (p.why="-" /\ q.why#"-" /\ ~p.gone[U] /\ q.gone[U] => q.why="client_aborted")
 /\ (p.why="-" /\ q.why#"-" /\ ~p.gone[D] /\ q.gone[D] => q.why="remote_aborted")
 /\ (p.expired#"idle" /\ q.expired="idle" => q.why="idle_timeout")
 /\ (~Timed(p) /\ q.expired \in {"writeup","writedown"} => q.why="write_timeout")
 \* 4,7. Every CONNECT goes over a connection that the far side accepted for it.
 /\ (q.asks>p.asks => q.conn \in p.opened)
 /\ (p.answer#"-" => q.answer=p.answer)
 /\ (p.answer#"success" /\ q.answer="success" => ~p.agreed /\ q.agreed /\ ~p.gone[D])
 \* 4. The agreement is the commit. Nothing fits between them.
 /\ (~p.agreed /\ q.agreed => q.answer="success")
 /\ (stop /\ ~p.admitted => ~q.admitted)
 /\ (p.gone[U] => q.asks=p.asks /\ q.finish[D]=p.finish[D])
 /\ (p.asks<q.asks => q.asks=p.asks+1 /\ Reach(p) /\ ~p.gone[D])
 /\ (p.partial /\ Reach(p) /\ p.expired="-" => q.expired#"answerWait")
 \* 5,6,9. No read after expiry. A successful last pass clears F.
 /\ (Reach(p) /\ p.expired="answerWait" => p.pulse=q.pulse)
 /\ (p.expired="bodyWait" /\ ~q.bodyHeld => q.expired#"bodyWait")
 /\ (p.bodyHeld => q.expired#"answerWait" \/ p.expired="answerWait")
 \* 14-17. A reset waits for acknowledgements, F or D. FIN is sent only for an end
 \* that was read, and a living side of a cut tunnel always gets the reset.
 /\ (Tunnelled(p) => \A d \in Dirs :
      /\ (p.finish[d]#"rst" /\ q.finish[d]="rst" =>
           ~Whole(p) /\ (Dead \/ p.waited \/ p.expired="drain" \/ ~p.unacked[d]))
      \* 15,16. F does not pass while a reset is possible.
      /\ ((~p.waited /\ q.waited) \/ (p.abortDrain /\ p.drainTo=d /\ p.expired#"drain" /\ q.expired="drain") =>
           ~(p.known[d] /\ Connected(p,Other(d)) /\ ~p.gone[Other(d)]
             /\ ((Len(p.passed[d])=Len(p.received[d]) /\ (d=D => p.head="passed"))
                 \/ (Timed(p) /\ ~p.room[d]))))
      \* 16. What found no room at T is never passed on.
      /\ (p.late[d] => q.passed[d]=p.passed[d] /\ q.head=p.head)
      /\ (Timed(p) /\ ~p.dropped[d] /\ q.dropped[d] /\ Pending(p,d) /\ ~p.gone[Other(d)] /\ ~Dead => ~p.room[d])
      /\ (p.finish[d]="-" /\ q.finish[d]="fin" => q.endPassed[d] \/ (d=U /\ q.link="tls12" /\ q.endRead[D]))
      /\ (~Done(p) /\ Done(q) /\ ~Whole(p) /\ ~p.gone[Other(d)] /\ Connected(p,Other(d)) => q.finish[d]="rst"))
 /\ (p.expired="answerWait" /\ Reach(p) /\ p.reply#"challenge" => R /\ p.cause="connection_read_timeout")
 /\ (p.expired="connect" => p.cause \in {"dns_timeout","connection_timeout"})
 /\ (p.expired#"setup" /\ q.expired="setup" => S /\ Reach(p) /\ ~p.agreed)
 /\ (p.answer="success" => q.reply=p.reply /\ q.asks=p.asks)
 /\ (p.answer="refusal" => q.asks=p.asks /\ p.contacted=q.contacted)
 \* 4,9,12,15-18. Check effects independently of Close's guard.
 /\ (Done(p) => [p EXCEPT !.seen=q.seen,!.endSeen=q.endSeen]=q)
 /\ (p.head="held" /\ q.head="none" => p.gone[U] \/ Dead \/ Timed(p) \/ p.expired="drain")
 /\ (Due(p) /\ ~Dead /\ Done(q) => \A d \in Dirs :
     ~p.gone[Other(d)] /\ ((~p.dropped[d] /\ Len(p.received[d])>Len(p.passed[d]))
          \/ (d=D /\ (p.head="held" \/ p.bodyHeld))) => ~p.room[d] /\ q.tried[d])
 /\ (Dead => exited')
 /\ (Open(p) /\ Drain(q) => q.lostOpen \/ (TLS(p) /\ q.endPassed[D]))
 /\ (Ref(p) /\ Drain(q) => q.body="whole" /\ ~q.bodyHeld)
 /\ (Open(p) /\ ~Open(q) => Both(p.endPassed) \/ TLS(p) \/ Either(q.gone) \/ Timed(p) \/ Dead)
 /\ (Open(p) /\ ~T /\ ~stop /\ ~Either(q.gone) /\ ~Both(p.endPassed) /\ ~TLS(p) => Open(q))
 /\ (Reach(p) /\ Done(q) => p.gone[U] \/ Dead)
 /\ (Ref(p) /\ Done(q) => GiveUp(p) \/ p.gone[U] \/ Dead)
 /\ (Drain(p) /\ Done(q) => Drained(p) \/ Both(p.gone) \/ Dead \/ p.expired="drain"
                      \/ p.gone[Other(p.drainTo)])
 /\ (Reach(p) /\ p.pulse#q.pulse =>
     /\ (p.wire \in {"200","200cl","200te","204","200bad"} => q.agreed /\ q.reply="agreement")
     /\ (p.wire \in {"407","407close"} => q.reply="challenge")
     /\ (p.wire \in {"403","403close"} => q.reply="refusal")
     /\ (p.wire="part" => q.reply=p.reply))
 /\ (Reach(p) /\ p.wire \in {"10te","invalid","101","10-103te","103bad","403bad"} /\ q.reply#p.reply => q.reply="unusable")
 /\ (Reach(p) /\ p.wire \in {"103","103te"} /\ q.reply#p.reply => q.reply="interim")
 /\ (\A d \in Dirs : p.endRead[d] => q.endRead[d])
Order == [][OrderStep]_v
ClockStep == \A e \in E : LET p==x[e] q==x'[e] IN
 /\ (Open(p) /\ Open(q) =>
      /\ (p.idleEpoch#q.idleEpoch <=> (p.received#q.received /\ ~p.dropped[U]) \/ p.passed#q.passed)
      /\ \A d \in Dirs : (p.writeEpoch[d]#q.writeEpoch[d] <=>
               p.passed[d]#q.passed[d] \/ (d=D /\ p.head="held" /\ q.head="passed")))
 /\ (p.expired#q.expired /\ q.expired="idle" => T /\ Open(p) /\ ~Either(p.gone))
 /\ (\A d \in Dirs : p.expired#q.expired /\ q.expired="write" \o d =>
       T /\ Open(p) /\ ((Len(p.received[d])>Len(p.passed[d]) /\ ~p.dropped[d])
                         \/ (d=D /\ p.head="held")))
Clocks == [][ClockStep]_v


\* Progress table (1-18). Same WF for every row. No WF on output sockets,
\* tokens, acknowledgements or network delivery. The R epoch changes
\* with every read, so a stream of bytes need not allow R to expire.
Work(e,A(_,_)) == Live(x[e]) /\ A(e,x[e])
Relay(e,d,A(_,_,_)) == Live(x[e]) /\ A(e,x[e],d)
FinalWork(e) == ~Dead /\ ~Done(x[e])
Fair ==
 /\ WF_v(ExpireDeadline) /\ WF_v(Exit)
 /\ \A e \in E :
     /\ WF_v(Work(e,Admit)) /\ WF_v(Work(e,Contact)) /\ WF_v(Work(e,Ask))
     /\ WF_v(Work(e,ReadReply)) /\ WF_v(Work(e,ReadChallenge)) /\ WF_v(Work(e,Replace))
     /\ WF_v(Work(e,Refuse)) /\ WF_v(Work(e,ReadBody))
     /\ WF_v(Work(e,PassRefusal)) /\ WF_v(FinalWork(e) /\ PassHead(e,x[e]))
     /\ WF_v(Work(e,TLSReply)) /\ WF_v(Work(e,Discard)) /\ WF_v(Close(e,x[e]))
     /\ WF_v(Work(e,ExpireConnect)) /\ WF_v(Work(e,ExpireBody))
     /\ WF_v(Work(e,Serve)) /\ WF_v(Work(e,Second)) /\ WF_v(Work(e,ExpireSetup)) /\ WF_v(FinalWork(e) /\ ExpireCut(e,x[e]))
     /\ WF_v(Work(e,ExpireDrain)) /\ WF_v(Work(e,ExpireIdle))
     /\ (\A b \in BOOLEAN : WF_v(x[e].pulse=b /\ Work(e,ExpireWait)))
     /\ \A d \in Dirs :
         /\ WF_v(FinalWork(e) /\ Notice(e,x[e],d))
         /\ WF_v(FinalWork(e) /\ Pass(e,x[e],d))
         /\ WF_v(Relay(e,d,Receive)) /\ WF_v(Relay(e,d,ReadEnd))
         /\ WF_v(Relay(e,d,PassEnd)) /\ WF_v(Relay(e,d,DrainEnd))
         /\ WF_v(FinalWork(e) /\ SafeReset(e,x[e],d))
         /\ WF_v(Relay(e,d,ExpireWrite))
\* Progress. One input slot for the HTTP stream. Each item must
\* arrive or lose its connection. Finite payload bounds make catching
\* up infinitely often equivalent to eventual delivery of each item.
Network ==
 IF ~On("lag") \/ Bad("noDelivery") THEN TRUE ELSE
 \A e \in E :
    /\ []<>(~Live(x[e]) \/ x[e].gone[U] \/ x[e].req="-" \/ x[e].requestHere)
    /\ []<>(~Live(x[e]) \/ x[e].gone[D] \/ x[e].wire="-" \/ x[e].wireHere)
    /\ \A d \in Dirs : []<>(~Live(x[e]) \/ x[e].gone[d] \/ ~Connected(x[e],d)
           \/ (x[e].here[d]=Len(x[e].sent[d]) /\ (x[e].ended[d] => x[e].finHere[d])))
FairSpec == Spec /\ Fair /\ Network

\* 1-4,17. Arrived whole, even if no decision yet.
\* 19. Only for a client that is served. A place in the queue is promised nothing
\* while no slot is free.
New(p) == p.taken /\ p.requestHere /\ p.phase="new"
Waits(p) == ~p.taken /\ p.req#"-" /\ ~p.gone[U] /\ ~Done(p)
Queue == \A e \in E : []<>~(Waits(x[e]) /\ ~stop /\ Cardinality(Serving)<K)
Independent == \A e \in E : New(x[e]) ~> (x[e].admitted \/ x[e].answer="refusal" \/ Done(x[e]))
\* 4,6,7. No additional assumption of peer delivery. Quantify over each
\* outstanding attempt: once replaced it cannot answer for the new hop.
Quiet(e) == (<>[]x[e].pulse) \/ (<>[](~x[e].pulse))
SentFinal(p) == p.wire \in (Headers \ {"103","103te","part"})
                \/ p.reply \in {"agreement","challenge","refusal","unusable"}
                \/ p.gone[D] \/ p.cause="connection_terminated"
WaitingToken(p) == Ready(p) /\ (p.hop="connected" \/ p.reply="challenge") /\ ~p.tokenReady
Writing(p) == Ready(p) /\ p.partial
Outstanding(p) == Reach(p) /\ p.hop="asked" /\ ~p.partial /\ ~SentFinal(p)
AnswerCondition(e) ==
 \/ Mode="direct"
 \/ S \* 6. The limit alone is enough, whatever the upstream proxy does.
 \/ <>Dead
 \/ /\ (WaitingToken(x[e]) ~> ~WaitingToken(x[e]))
    /\ (Writing(x[e]) ~> ~Writing(x[e]))
    /\ ((R /\ Quiet(e)) \/ (Outstanding(x[e]) ~> ~Outstanding(x[e])))
AdmissionProgress == \A e \in E :
 AnswerCondition(e) => (Reach(x[e]) ~> (x[e].answer#"-" \/ Done(x[e])))
\* 4,17. An agreement that has arrived is read, and that is the commit. A cause that
\* comes before the read, an abort or D discharges it. The signal does not.
Agreed(p) == Ready(p) /\ p.wireHere /\ p.wire \in {"200","200cl","200te","204","200bad"}
AgreementProgress == \A e \in E : Agreed(x[e]) ~>
 (x[e].answer="success" \/ Done(x[e]) \/ x[e].cause#"-" \/ Either(x[e].gone))
\* 12. FIN waits behind earlier bytes. The exception concerns up only.
Readable(p,d) == Open(p) /\ ~Pending(p,d) /\ ~(d=U /\ TLS(p))
ReadGoal(e,d) ==
 /\ (\A i \in 1..M :
     (Readable(x[e],d) /\ x[e].here[d]>=i /\ Len(x[e].received[d])=i-1)
     ~> (Len(x[e].received[d])>=i \/ ~Open(x[e]) \/ (d=U /\ TLS(x[e]))))
 /\ ((Readable(x[e],d) /\ x[e].finHere[d] /\ ~x[e].endRead[d]
      /\ x[e].received[d]=x[e].sent[d])
     ~> (x[e].endRead[d] \/ ~Open(x[e]) \/ (d=U /\ TLS(x[e]))))
ReceiveProgress == \A e \in E,d \in Dirs : ReadGoal(e,d)
\* 4,12,15. A change of phase is an alternative premise, not disposal.
RoomCondition(e,d) == ([]<>x[e].room[d]) \/ T \/ (<>Dead)
Moves(e,d) == RoomCondition(e,d) \/ (<>(Drain(x[e]) \/ Done(x[e])))
PassGoal(e,d) ==
 /\ (d=D => (x[e].head="held" ~> (x[e].head#"held")))
 /\ \A i \in 1..M :
      (x[e].answer="success" /\ ~x[e].dropped[d] /\ Len(x[e].received[d])>=i)
      ~> (Len(x[e].passed[d])>=i \/ x[e].dropped[d])
HeldProgress == \A e \in E,d \in Dirs : Moves(e,d) => PassGoal(e,d)
\* 14. Includes early ends only on commit.
EndProgress == \A e \in E,d \in Dirs :
 (Moves(e,d) /\ ~(d=U /\ Link="tls12")) =>
 ((Open(x[e]) /\ x[e].endRead[d]) ~> (x[e].endPassed[d] \/ ~Open(x[e])))
BothProgress == \A e \in E :
 (RoomCondition(e,U) /\ RoomCondition(e,D)) =>
 ((Open(x[e]) /\ Both(x[e].ended)) ~> Done(x[e]))
\* 15. lostOpen is set on the report, even when it changes phase.
GoneProgress == \A e \in E : (x[e].gone[U] \/ x[e].lostOpen) ~> Done(x[e])
\* 8,9. Content is bounded by M, so infinite trickling is excluded.
RefCondition(e) == R \/ (<>Dead) \/ (<>(x[e].answer="refusal" /\ (~x[e].remote
      \/ x[e].body \in {"whole","cut"} \/ x[e].wire \in {"end","cut"} \/ x[e].gone[D])))
RefusalProgress == \A e \in E : RefCondition(e) => (Ref(x[e]) ~> Done(x[e]))
\* 16. Finite M implies a last relay step in every infinite open behaviour.
IdleProgress == \A e \in E : T => (Open(x[e]) ~> Done(x[e]))
\* 17. No fairness on Signal.
StopProgress == stop ~> (exited /\ (\A e \in E : Done(x[e])))
\* 4,6,7. Separate prose probes. They do not strengthen the progress rows.
HeadGoal(e) == (x[e].head="held" /\ x[e].room[D]) ~>
 (x[e].head="passed" \/ x[e].gone[U] \/ Timed(x[e]) \/ Dead \/ x[e].expired="drain")
ContactGoal(e) == x[e].admitted ~> (x[e].contacted \/ x[e].causeAtAnswer \in Causes
                                   \/ x[e].gone[U] \/ Dead)
FairHeader == \A e \in E : ([]<>x[e].room[D]) => HeadGoal(e)
Prose == \A e \in E : ContactGoal(e) /\ HeadGoal(e)
ChallengeDuty == \A e \in E : AnswerCondition(e) =>
 ((Reach(x[e]) /\ x[e].reply="challenge") ~>
  ((x[e].asks=2 /\ x[e].reply#"challenge") \/ x[e].answer="refusal" \/ x[e].gone[U] \/ Dead))
=============================================================================
