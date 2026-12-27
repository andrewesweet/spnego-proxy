---------------------------- MODULE TunnelTrace ----------------------------
(***************************************************************************
 Does some behaviour of Tunnel, with hidden steps, explain a recording?

 `lab trace` writes many recordings into one definition of Recs and starts
 TLC once. Each recording is one exchange. It holds only the outputs of the
 proxy, in the order in which the lab read them. With each output stands
 what the environment had done before it:

   au, ad   units of payload sent by the client and by the far side
   eu, ed   the side has ended its sending
   ru       the client has reset; rd is the far connection reset (0: none)
   h        entries of http that the upstream proxy has sent
   s        the signal to stop was sent
   f        clocks that can have expired by then, from the times in Go
   soon     the target has aborted within 1 s after its handshake (TUNNEL-4, Undecided)
   known    the known differences that may explain this copy of the recording. They
            are planted faults of Tunnel. A recording is first judged with none

 A thing that was sent reaches the model in a hidden step at any later time,
 or never. So a send that the proxy could not know of is no contradiction.
 An output is a condition on the state. It stays true once it is true, so
 an output that the lab read late is no contradiction either.

 Nobody sees an acknowledgement, so Ack is free in a cut tunnel, and the end of
 F after T (ExpireCut) can explain nothing more. That a reset came too early is
 for Go to say, which reads the counters of the kernel.

 The module adds no step to Tunnel. Faithful says so, and SafeAll that no rule
 is broken on the way. The test TestModuleIsFaithful in lab/internal/trace
 checks both on recordings that reach every part of this module.
 ***************************************************************************)
EXTENDS Tunnel, Integers
CONSTANT Recs
VARIABLES rec, idx, fed
tv == <<v,rec,idx,fed>>
\* TLC would build all of Recs anew at each use, so a register holds it.
Store == 1000
ASSUME Len(Recs)<Store /\ TLCSet(Store,Recs)
Rec == TLCGet(Store)[rec]
Out == Rec.outs[idx+1]
p1 == x[1]
\* Takes the place of Bad.
KnownBad(f) == f \in Rec.known
\* S is one step of time, which passes when Go says that it can have passed.

TraceInit == Init /\ rec \in 1..Len(Recs) /\ idx=0 /\ fed=0

(***************************************************************************
 Inputs. A unit, an end or a reset that was handed over is read in the very
 next step. Whoever would read it later can also be handed it later, so the
 order loses no behaviour and saves many states.
 ***************************************************************************)
Owed(p,d) == Len(p.sent[d])>Len(p.received[d]) \/ (p.ended[d] /\ ~p.endRead[d]) \/ (p.reset[d] /\ ~p.gone[d])
Handed(p) == p.wire#"-" \/ Owed(p,U) \/ Owed(p,D)
FarNow(c) == c=(IF p1.retry THEN 2 ELSE 1)
Keep == UNCHANGED <<rec,idx,fed>>
Item == Rec.http[fed+1]
Feed(p) ==
 \/ /\ Keep
    /\ \/ (p.phase="new" /\ ClientCONNECT(1,p) /\ x'[1].req=Rec.req)
       \/ \E d \in Dirs :
            /\ Len(p.sent[d])<(IF d=U THEN Out.au ELSE Out.ad) /\ (Open(p) => Held(p,d)<B) /\ Send(1,p,d)
       \/ (Out.eu /\ Len(p.sent[U])=Rec.nu /\ End(1,p,U))
       \/ (Out.ed /\ Len(p.sent[D])=Rec.nd /\ p.hop="agreed" /\ End(1,p,D))
       \/ (Out.ru /\ Reset(1,p,U))
       \/ (Out.rd#0 /\ FarNow(Out.rd) /\ Reset(1,p,D))
 \/ /\ fed<Out.h /\ fed'=fed+1 /\ UNCHANGED <<rec,idx>>
    /\ \/ (FarNow(Item.c) /\ Reach(p) /\ Item.k \in Headers /\ SendReply(1,p) /\ x'[1].wire=Item.k)
       \/ (FarNow(Item.c) /\ Reach(p) /\ Item.k="rest" /\ ChallengeBody(1,p))
       \/ (FarNow(Item.c) /\ Ref(p) /\ ~p.bodyHeld /\ Item.k \in {"piece","end","cut"} /\ SendBody(1,p) /\ x'[1].wire=Item.k)
       \/ (FarNow(Item.c) /\ Reach(p) /\ Item.k="fin" /\ NoAnswer(1,p))
       \* The end of a connection after a whole answer, or on one that was replaced, tells nothing.
       \/ ((Item.k="fin" /\ p.reply \notin {"-","interim"}) \/ (Item.c=1 /\ p.retry)) /\ UNCHANGED v
Take(p) ==
 /\ Keep /\ Live(p)
 /\ \/ (Reach(p) /\ (ReadReply(1,p) \/ ReadChallenge(1,p)))
    \/ (Ref(p) /\ ReadBody(1,p))
    \/ TLSReply(1,p) \/ Discard(1,p)
    \/ \E d \in Dirs : Receive(1,p,d) \/ ReadEnd(1,p,d) \/ Abort(1,p,d)

(***************************************************************************
 Hidden steps of the proxy. The grouping under Live is that of Local.
 ***************************************************************************)
May(c) == c \in Out.f
Hidden(p) ==
 /\ Keep
 /\ \/ Close(1,p)
    \/ (~Done(p) /\ ~Dead /\ (Notice(1,p,U) \/ Notice(1,p,D) \/ PassHead(1,p) \/ (\E d \in Dirs : Pass(1,p,d))
                              \/ (Timed(p) /\ \E d \in Dirs : Ack(1,p,d) \/ Know(1,p,d) \/ SafeReset(1,p,d))))
    \/ (Live(p) /\
         \/ (p.phase="new" /\ Admit(1,p))
         \/ (Reach(p) /\
              \/ Contact(1,p) \/ Ask(1,p) \/ Replace(1,p)
              \/ (Rec.far="accept" /\ Accept(1,p))
              \/ (Rec.far \notin {"accept","ignore"} /\ Fail(1,p) /\ last'=Rec.far)
              \/ (Rec.far \in TLSCauses /\ TLSFail(1,p) /\ x'[1].cause=Rec.far)
              \/ (Rec.soon /\ Out.rd#0 /\ Fail(1,p) /\ last' \in {"connection_refused","connection_terminated"})
              \/ (May("S") /\ ExpireSetup(1,p))
              \/ (May("C") /\ ExpireConnect(1,p) /\ x'[1].cause=(IF Rec.far="dns_error" THEN "dns_timeout" ELSE "connection_timeout")))
         \/ Refuse(1,p)
         \/ (May("R") /\ ExpireWait(1,p))
         \/ (Ref(p) /\ (PassRefusal(1,p) \/ (May("Fbody") /\ ExpireBody(1,p))))
         \/ (May("Fdrain") /\ ExpireDrain(1,p))
         \/ (May("idle") /\ ExpireIdle(1,p))
         \/ \E d \in Dirs :
              \/ (Rec.block /\ Room(1,p,d)) \/ PassEnd(1,p,d) \/ DrainEnd(1,p,d)
              \/ (Drain(p) /\ p.abortDrain /\ (Ack(1,p,d) \/ Know(1,p,d)))
              \/ (May("write" \o d) /\ ExpireWrite(1,p,d)))
    \/ (May("D") /\ ExpireDeadline)
    \/ (stop /\ Exit)
\* Without a side that stopped reading there is always room.
Roomy == Rec.block \/ (x'[1].room[U] /\ x'[1].room[D])

(***************************************************************************
 Outputs.
 ***************************************************************************)
Retired(c) == c=1 /\ p1.retry
\* The proxy's connection towards the receiver of d is closed.
Shut(d,c) == IF d=D THEN ~p1.clientOpen ELSE Done(p1) \/ p1.hop="closed" \/ Retired(c)
\* close() answers bytes that nobody read, or that come later, with a reset.
Unread(d) == (IF d=D THEN Out.au+(IF Out.eu THEN 1 ELSE 0) ELSE Out.ad+Out.h) >
             Len(p1.received[Other(d)])+(IF d=U THEN fed ELSE 0) \/ ~p1.admitted \/ Link#"plain"
HeadOut == p1.answer="refusal" /\ (~p1.bodyHeld \/ p1.content# <<>> \/ (p1.remote /\ p1.body="whole"))
Seen(o) ==
 CASE o.k="conn"  -> p1.contacted /\ (o.n=1 \/ (p1.retry /\ p1.hop#"none"))
   [] o.k="ask"   -> p1.asks>=o.n /\ (o.n=1 \/ (o.c=2)=p1.retry)
   [] o.k="ok"    -> p1.head="passed" /\ p1.code=o.n
   [] o.k="ref"   -> HeadOut /\ p1.code=o.n /\ p1.error=o.e
   [] o.k="part"  -> Len(p1.out)>=o.n
   [] o.k="whole" -> p1.answer="refusal" /\ p1.body="whole" /\ ~p1.bodyHeld /\ ~p1.cutClose
                     /\ (o.e="close" => p1.finish[D]="fin") /\ (p1.remote => Len(p1.out)=o.n)
   [] o.k="arr"   -> Len(p1.passed[o.d])>=o.n
   \* FIN comes after every byte that was passed on.
   [] o.k="end"   -> \/ p1.finish[o.d]="fin" /\ Len(p1.passed[o.d])=o.n /\ (o.e="cut" => p1.cutClose)
                     \/ o.d=U /\ (p1.answer#"success" \/ Retired(o.c)) /\ Shut(U,o.c)
   [] o.k="reset" -> \/ p1.finish[o.d]="rst"
                     \/ Shut(o.d,o.c) /\ Unread(o.d)
                     \/ o.d=U /\ (p1.answer#"success" \/ Retired(o.c)) /\ Shut(U,o.c)
   [] o.k="exit"  -> exited
   [] o.k="log"   -> p1.log#<<>> /\ p1.log[1][1]=o.e
   [] OTHER -> FALSE

Observe == /\ Seen(Out) /\ idx'=idx+1 /\ UNCHANGED <<v,rec,fed>>
TraceNext ==
 /\ idx<Len(Rec.outs)
 /\ LET p==x[1] IN
    \/ (~Handed(p) /\ Observe)
    \/ (Handed(p) /\ Take(p) /\ Roomy)
    \/ (~Handed(p) /\ (Hidden(p) \/ (~Done(p) /\ ~Dead /\ Live(p) /\ Feed(p)) \/ (Out.s /\ Keep /\ Signal /\ (Dead' => May("D")))) /\ Roomy)
TraceSpec == TraceInit /\ [][TraceNext]_tv

\* These parts of the state enable nothing. They are for properties of Tunnel.
Forget(p) == [p EXCEPT !.idleEpoch=FALSE,!.late=Pair(FALSE),!.writeEpoch=Pair(FALSE),!.pulse=FALSE,!.tried=Pair(FALSE),
                       !.lengthHint=FALSE,!.causeAtAnswer="-",!.target=0,!.says="-",
                       !.why=IF Rec.logged THEN p.why ELSE "-",!.log=IF Rec.logged THEN p.log ELSE <<>>]
View == <<rec,idx,fed,Forget(x[1]),stop,deadline,exited>>

\* One worker, so that a register belongs to all states. Prints how far each
\* recording was explained. The last line of a recording is its verdict.
ASSUME \A i \in 1..Len(Recs) : TLCSet(i,-1)
Report == IF idx>TLCGet(rec) THEN TLCSet(rec,idx) /\ PrintT(<<"explained",rec,idx,Len(Rec.outs)>>) ELSE TRUE
\* Nothing more to learn about a recording that is explained to its end.
Open1 == TLCGet(rec)<Len(Rec.outs) \/ idx=Len(Rec.outs)
Faithful == [][Next]_v
SafeAll == Rec.known={} => Streams /\ Admission /\ Success /\ Barrier /\ Retry /\ Refusal /\ Ends /\ Logged /\ Process
=============================================================================
