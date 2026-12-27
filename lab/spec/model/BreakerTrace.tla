---------------------------- MODULE BreakerTrace ----------------------------
(***************************************************************************
 Does some behaviour of Breaker, with hidden steps, explain a recording?

 `lab trace -area breaker` writes many recordings into one definition of Recs
 and starts TLC once. Each recording is the life of one proxy process. Times
 are in units of 0.1 ms on one clock:

   conn   the requests 1..conn are CONNECTs, the others are plain
   arr    when request i was sent, 0 if never. The proxy judges it at most
          Brief later, because requests of one instant have no order. It is at
          most Soon later if an attempt has ended or the file has changed since:
          that is the 1 s of BREAKER-1 and 2. BREAKER-9 has only Brief, see Fresh
   evs    what the environment did, at its exact time: "leave" i, and "answer"
          c to KDC exchange x. `read` says that the kernel showed that the proxy
          has read it. An answer with a ticket has its `end`. That of a TGT has
          the replacement time `due` too, and says if the ticket can be renewed.
          `g` is the first exchange that granted this ticket: a KDC answers the
          copy of a message with the same one
   down   the times <<from,to>> in which no KDC could be reached
   files  changes of the password file. A proxy may see one up to `slack` late
   ex     requests to the KDC, at the time when the lab read them. `again` says
          that the same request, or for a proof the same proof, came before.
          `read` is that of the answer, which left at `said`, 0 if never. `from`
          is the exchange that granted the TGT in it
   up     the transmissions of request i to the upstream: when each was seen, if
          its answer was a 407 (`no`), when that was sent (`at`), and the exchange
          that granted the service ticket in it (`from`, 0 if the lab cannot tell)
   last   the last moment of the recording
   out    what became of request i: "ok" (the answer of the upstream),
          "refused" or "none", and when the lab saw it
   known  the known differences of today's proxies that may explain it

 The steps of the proxy are hidden, also those that the lab saw later: a
 request to the KDC or a decision happens at most Sec before it is seen. So
 the lab's own delay is no contradiction, and "at once" is at most 1 s.
 First is the tolerance of BREAKER-3 for the first message of an attempt and for
 the next one, or the end, after an answer. It is 1 s too.

 The clock does not tick. It jumps to the next moment at which something is
 due. Every other step is a step of Breaker, except these:

   Skip      an answer that nobody waits for, or a departure after the decision.
             Also one that nothing shows as read, while the answer to a copy of
             the same message is still to come
   Blur      the tolerance of BREAKER-1 and 9 for a request near an opening or
             a closing: it may be let in just after the one or before the other
   Late1     and it may be refused just after the end of a failed attempt, just
             after the closing or just after the pause for proofs
   Nudge     the tolerance of BREAKER-6, 15 and 16: the replacement time and the
             ends of the two pauses may come up to 1 s earlier or later
   Fade      that of BREAKER-10: a ticket may end up to 1 s earlier or later
   Differ    steps that only a known difference explains, and Extra

 There is one KDC. The proxy cannot know that it is not the primary, so it is.
 While it can be reached, an attempt fails only after a packet, and one without
 a packet ends only as a withdrawal or for want of a password. An attempt that
 has met a time in which it could not be reached may fail without a packet, or
 go on with its search up to L.
 An answer that the proxy has read counts as read before the end, except at L.
 A proxy that gives up and then still empties the socket would be wronged.
 ***************************************************************************)
EXTENDS Breaker
CONSTANTS Recs, Sec, Soon, First
VARIABLES rec, idx, fed, sent, cur, tally, fin, got, drift
\* tkt    the exchanges that granted the service ticket that is held, the one before
\*        (`old`, replaced at `at`), and the one that the attempt has read (`next`)
\* over   when the last attempt ended, and `lead`, the request that had started it
\* shut   when the breaker closes, or has closed last
VARIABLES tkt, over, shut
seen == <<tkt,over,shut>>
own == <<rec,idx,fed,sent,cur,tally,fin,got,drift,seen>>
tv == <<vars,own>>
Store == 1000
ASSUME Len(Recs)<Store /\ TLCSet(Store,Recs)
Rec == TLCGet(Store)[rec]
NoPlan == <<>>
Answers == {"Preauth","GrantAS","Accept","Reject","GrantService","Renewed","Decline","RefuseTGT","NamedError","OtherError"}
Steps == StartNames \cup (EndNames \ {"Cancel"}) \cup {"AS","Proof","Copy","TGS","Renew","Resend","Abandon"}
  \cup {"Join","Rejoin","Refuse","Forward","ResendUpstream","Challenge","Plain407","Leave","Notice","Read","Bar","File"}
  \cup {"EarlyTGT","EarlyTicket"} \cup Answers
OneKdc == {"primary"}
Allows(id) == id \in Rec.known
Uses(id) == Allows(id) /\ drift'=drift \cup {id}

\* What replaces definitions of Breaker. A ticket has the times that the KDC gave
\* it, and the name of the exchange that granted it. A TGT that cannot be renewed
\* is one that was presented for renewal.
RecTgt(u,id) == LET e == Rec.evs[got] IN
  [NoTgt EXCEPT !.expiry=e.end, !.replace=e.due, !.renewed=~e.renew, !.id=e.g]
RecEnds == IF a.answer#"service" THEN {0} ELSE {Rec.evs[got].end}
RecOld == \/ /\ a.over \/ Barred(a.value) \/ (Spent /\ a.proof="none")
             /\ g.renewed \/ Fixed
          \/ Allows("early-refresh")
RecWay == a.due /\ ~a.newTgt /\ ~Allows("early-refresh")
          /\ ((~a.over /\ ~Barred(a.value) /\ (~Spent \/ a.proof#"none")) \/ CanRenew)
\* Breaker keeps its rules in every behaviour, so nobody has to watch it.
Unwatched(n,d,y) == audit
Unchecked(n,d,y,b) == "ok"

Now(k) == idx<Len(Rec.evs) /\ Rec.evs[idx+1].t=t /\ Rec.evs[idx+1].k=k
Ev == Rec.evs[idx+1]
Up(i) == Rec.up[i]
Unseen(i) == r[i].sent=Len(Up(i))
\* The upstream has refused the last transmission, and the proxy does not know it yet.
Denied(i) == r[i].state="forwarded" /\ r[i].finals=0 /\ r[i].sent \in 1..Len(Up(i)) /\ Up(i)[r[i].sent].no
\* 5. The ticket in the next transmission is the held one. The one before it can
\* only be in a transmission that did not wait for the attempt that replaced it.
Carries(i) == LET f == Up(i)[r[i].sent+1].from IN
  f \in {0,tkt.id} \/ (f=tkt.old /\ t-tkt.at<Sec /\ r[i].state \in {"absent","again"})
Decided(i) == r[i].state \in {"forwarded","refused","gone"}
Owing == {i \in Ids : Rec.arr[i]#0 /\ (r[i].sent<Len(Up(i)) \/ (Rec.out[i].k="refused" /\ r[i].state#"refused")
                                        \/ (Rec.out[i].k="ok" /\ ~Decided(i)))}
Coming(i) == r[i].state="absent" /\ Rec.arr[i]#0 /\ Rec.arr[i]<=t
\* Requests with the same outcome can change places. So the one that ended first
\* goes first, and decisions that do not touch each other go by number.
Moment(i) == IF Len(Up(i))>0 THEN Up(i)[1].t ELSE Rec.out[i].t
Before(i,j) == Moment(i)<Moment(j) \/ (Moment(i)=Moment(j) /\ i<j)
Quiet(i) == \A j \in 1..Len(Up(i)) : ~Up(i)[j].no
Like(i,j) == /\ Rec.out[i].k#"none" /\ Rec.out[i].k=Rec.out[j].k /\ Len(Up(i))=Len(Up(j)) /\ Quiet(i) /\ Quiet(j)
Brief == IF Soon<1000 THEN Soon ELSE 1000
\* Something has happened since request i came that may come before it.
Moved(i) == over.t>=Rec.arr[i] \/ \E f \in 1..fed : Rec.files[f].t>=Rec.arr[i]
\* 9. A request that came while the breaker was open meets it open.
Fresh(i) == r[i].state="absent" => ~(Rec.arr[i]>shut-C+Sec /\ Rec.arr[i]<shut-Brief)
Turn(i) == Coming(i) /\ (t<=Rec.arr[i]+Brief \/ Moved(i)) /\ \A j \in Ids \ {i} : Coming(j) /\ Like(i,j) => Before(i,j)
Next1(i) == \A j \in Pending \ {i} : IF r[i].state="retry" THEN r[j].state="retry" /\ (Like(i,j) => Before(i,j))
                                    ELSE r[j].state="retry" \/ i<j
Order(i) == IF r[i].state="absent" THEN Turn(i) ELSE Next1(i)
Missed == \E k \in 1..Len(Rec.down) : Rec.down[k][1]<=t /\ a.since<=Rec.down[k][2]
\* When the attempt must have gone on: it has begun, or it has read an answer.
Going == IF ~a.active THEN {} ELSE IF ~a.sent THEN (IF Missed THEN {} ELSE {a.since+First})
         ELSE IF cur={} /\ sent>0 /\ Rec.ex[sent].read /\ Rec.ex[sent].said#0 THEN {Rec.ex[sent].said+First} ELSE {}
\* Something is left that must still leave a trace.
Mute == x.wake \/ \E m \in Going : Rec.last>m
Finished == idx=Len(Rec.evs) /\ sent=Len(Rec.ex) /\ Owing={} /\ ~Mute
\* Is this decision for request i one that the lab saw soon after?
Refusal(i) == Unseen(i) /\ (Rec.out[i].k="none" \/ (Rec.out[i].k="refused" /\ t<=Rec.out[i].t /\ Rec.out[i].t<=t+Sec))
\* Refuse computes the wait in model ticks at the decision. The
\* header may follow later. Round up at that instant, to at least 1 s.
Row(i,d) ==
 LET o == Rec.out[i] IN
 IF ~Rec.rows \/ "status" \notin DOMAIN o THEN TRUE
 ELSE /\ d.status=o.status
      /\ IF d.status#503 THEN TRUE ELSE
          LET rest == d.retry-(o.t-t)
              seconds == IF rest<=First THEN 1 ELSE (rest+First-1) \div First
          IN seconds-1<=o.retry /\ o.retry<=seconds+1
Sending(i) == LET j == r[i].sent+1 IN
  IF Len(Up(i))<j THEN Rec.out[i].k="none" ELSE t<=Up(i)[j].t /\ Up(i)[j].t<=t+Sec /\ Carries(i)
Reads407(i) == Denied(i) /\ LET at == Up(i)[r[i].sent].at IN at<=t /\ t<=at+Sec

TraceInit == /\ Init /\ rec \in 1..Len(Recs)
             /\ \A i \in Ids : r[i].method=IF i<=Rec.conn THEN "connect" ELSE "plain"
             /\ idx=0 /\ fed=0 /\ sent=0 /\ cur={} /\ tally=FALSE /\ fin=-First /\ got=0 /\ drift={}
             /\ tkt=[id |-> 0, old |-> 0, at |-> -Sec, next |-> 0] /\ over=[t |-> -1, lead |-> 0, named |-> FALSE] /\ shut=0

(***************************************************************************
 Steps of Breaker, bound to the recording.
 ***************************************************************************)
Sends(e,d) ==
 /\ sent<Len(Rec.ex) /\ d[1]="primary"
 /\ LET p == Rec.ex[sent+1] IN
    /\ t<=p.t /\ p.t<=t+Sec /\ (~a.sent => p.t<=a.since+First \/ Missed)
    /\ CASE e="AS" -> p.k="as"
         [] e="Proof" -> p.k="proof" /\ d[2]=p.v
         [] e="Copy" -> p.k="proof" /\ p.again
         [] e="TGS" -> p.k="tgs" /\ p.from=d[2]
         [] e="Renew" -> p.k="renew" /\ p.from=d[2]
         [] e="Resend" -> p.k=d[2] /\ p.again
         [] OTHER -> FALSE
 /\ sent'=sent+1 /\ cur'=(IF e \in {"Copy","Resend"} THEN cur ELSE {}) \cup {sent+1}
MustRead == got#0 /\ Rec.evs[got].read
\* Somebody asks now whether a ticket or a pause is over.
Asked == \E i \in Ids : Coming(i) \/ Denied(i)
Bound ==
 LET e == event' d == detail' IN
 CASE e \in StartNames \cup {"Join","Rejoin"} ->
                     (IF e="Refresh" THEN TRUE ELSE Order(d[1]) /\ Fresh(d[1])) /\ UNCHANGED <<idx,fed,sent,cur,tally,fin,got,drift>>
   [] e="Bar" -> UNCHANGED <<idx,fed,sent,cur,tally,fin,got,drift>>
   [] e="Read" -> /\ got'=0 /\ drift'=(IF a.answer \in {"accept","renewed","grantAS"} THEN drift \ {"due"} ELSE drift)
                  /\ UNCHANGED <<idx,fed,sent,cur,tally,fin>>
   [] e \in {"EarlyTGT","EarlyTicket"} -> (IF a.active /\ e="EarlyTGT" THEN TRUE ELSE Asked) /\ UNCHANGED <<idx,fed,sent,cur,tally,fin,got,drift>>
   [] e="Notice" -> Rec.out[d[1]].k="none" /\ UNCHANGED <<idx,fed,sent,cur,tally,fin,got,drift>>
   [] e \in {"Forward","ResendUpstream"} -> Sending(d[1]) /\ Order(d[1]) /\ UNCHANGED <<idx,fed,sent,cur,tally,fin,got,drift>>
   [] e="Challenge" -> Reads407(d[1]) /\ UNCHANGED <<idx,fed,sent,cur,tally,fin,got,drift>>
   [] e="Plain407" -> Reads407(d[1]) /\ UNCHANGED <<idx,fed,sent,cur,tally,fin,got,drift>>
   [] e="Refuse" -> /\ Refusal(d[1]) /\ Row(d[1],d[2]) /\ Order(d[1]) /\ UNCHANGED <<idx,fed,sent,cur,fin,got,drift>>
                    /\ tally'=(Allows("breaker-counts-refusals") /\ r[d[1]].state \in {"absent","retry"} /\ ~Open)
   [] e="Leave" -> Now("leave") /\ Ev.i=d[1] /\ idx'=idx+1 /\ UNCHANGED <<fed,sent,cur,tally,fin,got,drift>>
   [] e="File" -> /\ fed<Len(Rec.files) /\ Rec.files[fed+1].t<=t /\ d[1]=Rec.files[fed+1].v
                  /\ fed'=fed+1 /\ UNCHANGED <<idx,sent,cur,tally,fin,got,drift>>
   \* What follows is sent at once. An end instead is a Failure, which also gives up.
   [] e="Abandon" -> /\ sent<Len(Rec.ex) /\ Rec.ex[sent+1].t<=t+Sec /\ (\A n \in cur : ~Rec.ex[n].read)
                     /\ cur'={} /\ UNCHANGED <<idx,fed,sent,tally,fin,got,drift>>
   [] e \in Packets -> Sends(e,d) /\ UNCHANGED <<idx,fed,tally,fin,got,drift>>
   [] e \in EndNames -> /\ (e="Failure" => (a.sent \/ Missed) /\ ~MustRead /\ \A n \in cur : ~Rec.ex[n].read) /\ (e="Void" => MustStop \/ Expired)
                        /\ cur'={} /\ got'=0 /\ fin'=IF e \in {"Failure","Timeout"} THEN t ELSE fin
                        /\ drift'=drift \ ((IF a.refresh THEN {"resume"} ELSE {}) \cup (IF a.mine>0 THEN {"free"} ELSE {}) \cup (IF e="Success" THEN {"ticket"} ELSE {}))
                        /\ UNCHANGED <<idx,fed,sent,tally>>
   [] OTHER -> /\ Now("answer") /\ Ev.x \in cur /\ d= <<Ev.c,"primary">>
               /\ idx'=idx+1 /\ got'=idx+1 /\ cur'={} /\ UNCHANGED <<fed,sent,tally,fin,drift>>
\* Nothing depends on when such an answer is read, so it is read at once.
AtOnce == MustRead /\ a.answer \in {"25","24","accept","renewed","grantAS"} /\ ~Expired
Step == /\ ~tally /\ IF AtOnce THEN Read ELSE Next
        /\ UNCHANGED rec /\ Bound

(***************************************************************************
 The other steps.
 ***************************************************************************)
Only(e,y) == event'=e /\ detail'= <<>> /\ x'=y /\ UNCHANGED <<audit,violation,rec>>
Skip == /\ ~tally
        /\ (Now("answer") /\ (Ev.x \notin cur \/ (~Ev.read /\ cur#{Ev.x}))) \/ (Now("leave") /\ r[Ev.i].state#"in")
        /\ Only("Skip",x) /\ idx'=idx+1 /\ cur'=(IF Now("answer") THEN cur \ {Ev.x} ELSE cur) /\ UNCHANGED <<fed,sent,tally,fin,got,drift>>
Blur == /\ ~tally /\ Open /\ (\E i \in Ids : Coming(i)) /\ UNCHANGED <<idx,fed,sent,cur,tally,fin,got,drift>>
        /\ sent<Len(Rec.ex) /\ Rec.ex[sent+1].t<=t+Sec
        /\ x.openUntil-t<=Sec \div 10 \/ t-(x.openUntil-C)<Sec
        /\ Only("Blur",[x EXCEPT !.openUntil=0])
\* A request within the tolerance may see either side of a change.
\* The ended attempt can have a named error. An expired wait has
\* one second left to report, unless a longer wait still applies.
LateRow(i) ==
 LET stopped == ~Usable /\ Barred(x.configured)
     wait == Longest({1} \cup (IF Open THEN {x.openUntil-t} ELSE {}) \cup
                     (IF ~Usable /\ Spent THEN {x.free-t} ELSE {}))
 IN \/ /\ stopped \/ (t-fin<Sec /\ over.t=fin /\ over.named)
       /\ Row(i,[status |-> 500])
    \/ /\ ~stopped
       /\ Row(i,[status |-> 503, retry |-> wait])
Late1 == /\ ~tally /\ UNCHANGED <<idx,fed,sent,cur,tally,fin,got,drift>>
         /\ \/ t-fin<Sec \/ (~Open /\ x.openUntil#0 /\ t-x.openUntil<Sec)
            \/ (Tries>0 /\ x.free#0 /\ x.free<=t /\ t-x.free<Sec)
         /\ \E i \in Ids : /\ Turn(i) /\ Refusal(i) /\ LateRow(i)
                          /\ Only("Late",[x EXCEPT !.r[i].state="refused", !.r[i].finals=1])
Count == /\ tally /\ tally'=FALSE /\ Uses("breaker-counts-refusals") /\ UNCHANGED <<idx,fed,sent,cur,fin,got>>
         /\ Only("Count",[x EXCEPT !.count=NextCount, !.openUntil=IF NextCount=N THEN t+C ELSE @])
\* Each moment moves at most once.
Moves(name) == name \notin drift /\ drift'=drift \cup {name}
Close(u) == u-t<=Sec /\ t-u<Sec
Shifted(u) == IF u>t THEN t ELSE u+Sec
Nudge == /\ ~tally /\ (IF a.active THEN TRUE ELSE Asked) /\ Pending={} /\ ~x.wake /\ UNCHANGED <<idx,fed,sent,cur,tally,fin,got>>
         /\ \/ g.id#0 /\ Close(g.replace) /\ Moves("due") /\ Only("Nudge",[x EXCEPT !.tgt.replace=Shifted(@)])
            \/ x.resume#0 /\ Close(x.resume) /\ Moves("resume") /\ Only("Nudge",[x EXCEPT !.resume=Shifted(@)])
            \* A refresh that waits for the end of the pause for proofs is late with it.
            \/ x.resume<=t /\ Tries>0 /\ x.free#0 /\ x.free<=t /\ t-x.free<Sec /\ Moves("resume") /\ Only("Nudge",[x EXCEPT !.resume=x.free+Sec])
            \/ ~a.active /\ x.proofs>0 /\ x.free>t /\ x.free-t<=Sec /\ Moves("free") /\ Only("Nudge",[x EXCEPT !.proofs=0])
Fade == /\ ~tally /\ Asked /\ Pending={} /\ ~x.wake /\ UNCHANGED <<idx,fed,sent,cur,tally,fin,got>>
        /\ \/ Held /\ x.ticket-t<=Sec /\ Moves("ticket") /\ Only("Fade",[x EXCEPT !.ticket=0])
           \/ ~Held /\ x.ticket#0 /\ t-x.ticket<Sec /\ Moves("ticket") /\ Only("Fade",[x EXCEPT !.ticket=@+Sec])
           \/ UNCHANGED drift /\ ~a.active /\ Usable /\ g.expiry-t<=Sec /\ Only("Fade",[x EXCEPT !.tgt=NoTgt])

(***************************************************************************
 Known differences, see lab/spec/DIFFERENCES.md. Each does one thing that the
 rules forbid, and only in a recording that names it.
 ***************************************************************************)
Differ ==
 /\ ~tally /\ UNCHANGED <<rec,idx,fed,sent,cur,tally,fin,got>>
 \* A 407 to a CONNECT leads to a refusal at once.
 /\ \/ Uses("second-connect") /\ \E i \in Ids : r[i].state="again" /\ Refusal(i) /\ Refuse(i)
    \* An old TGT is replaced in the path of a request, or not at all. If that
    \* brings nothing, the old tickets serve on.
    \/ x.wake /\ event#"Plain407" /\ Uses("early-refresh") /\ Only("Asleep",[x EXCEPT !.wake=FALSE])
    \/ /\ Uses("early-refresh") /\ ~x.wake /\ Pending={} /\ Held /\ (~Usable \/ g.replace<=t+Sec)
       /\ \E i \in Ids : Turn(i) /\ Fresh(i) /\ IF a.active THEN Join(i) ELSE ~Open /\ CanLogin /\ Admit(i)
    \/ Uses("early-refresh") /\ Held /\ \E i \in Ids : r[i].state="bad" /\ ~r[i].chal /\ Next1(i) /\ Sending(i) /\ Forward(i,FALSE)
    \* The others of a failed attempt go on to the next one, but not its starter.
    \/ Uses("burst-attempts") /\ t=fin /\ \E i \in Ids \ {over.lead} : /\ r[i].state="bad" /\ ~r[i].chal /\ Next1(i)
                                                       /\ Only("Retry",[x EXCEPT !.r[i].state="retry"])

\* An AS request that nobody needs. No proof follows, and its answer is skipped.
Extra == /\ ~tally /\ Uses("short-ticket") /\ a.active /\ a.step="idle" /\ Usable /\ g.expiry<t+31*Sec
         /\ sent<Len(Rec.ex) /\ LET p == Rec.ex[sent+1] IN p.k="as" /\ t<=p.t /\ p.t<=t+Sec
         /\ Only("Extra",x) /\ sent'=sent+1 /\ UNCHANGED <<idx,fed,cur,tally,fin,got>>

Urgent == tally \/ x.wake \/ Pending#{} \/ Expired \/ a.grant \/ a.fatal \/ MustStop
\* These moments must not pass unused. The clock stops at the first one.
Deadlines ==
 (IF idx<Len(Rec.evs) THEN {Ev.t} ELSE {}) \cup
 (IF sent<Len(Rec.ex) THEN {Rec.ex[sent+1].t} ELSE {}) \cup
 (IF fed<Len(Rec.files) THEN {Rec.files[fed+1].t+Rec.files[fed+1].slack} ELSE {}) \cup
 {Rec.arr[i]+Soon : i \in {j \in Ids : r[j].state="absent" /\ Rec.arr[j]#0}} \cup
 {Up(i)[r[i].sent+1].t : i \in {j \in Ids : r[j].sent<Len(Up(j))}} \cup
 {Rec.out[i].t : i \in {j \in Owing : Rec.out[j].k="refused"}} \cup
 (IF a.active THEN {a.since+L} ELSE {}) \cup Going
\* At these something changes.
Changes == {m \in {Rec.arr[i]+Brief : i \in {j \in Ids : r[j].state="absent" /\ Rec.arr[j]#0}} : m>t} \cup {m \in {g.expiry,g.replace,x.ticket,x.resume,x.free} : m>t /\ m<=Rec.last} \cup
 {m \in {Rec.down[k][1] : k \in 1..Len(Rec.down)} : m>t} \cup
 {m \in {Up(i)[r[i].sent].at : i \in {j \in Ids : Denied(j)}} : m>t}
\* Time ends tickets and the pause for proofs, as Pass does in Breaker.
Jump == /\ ~Urgent /\ UNCHANGED <<idx,fed,sent,cur,tally,fin,got,drift>>
        /\ LET all == Deadlines \cup Changes
               u == CHOOSE m \in all : \A n \in all : m<=n
           IN all#{} /\ u>t /\ Only("Jump",[x EXCEPT !.now=u, !.tgt=IF @.expiry<=u THEN NoTgt ELSE @,
                                    !.proofs=IF ~a.active /\ x.free<=u THEN 0 ELSE @])

Marks == /\ tkt'=CASE event'="Read" /\ a.answer="service" -> [tkt EXCEPT !.next=Rec.evs[got].g]
                   [] event'="Success" -> [id |-> tkt.next, old |-> tkt.id, at |-> t, next |-> 0]
                   [] OTHER -> tkt
         /\ over'=IF event' \in EndNames THEN [t |-> t, lead |-> a.starter, named |-> a.named] ELSE over
         /\ shut'=IF x'.openUntil>t /\ x'.openUntil#x.openUntil THEN x'.openUntil ELSE shut
TraceNext == ~Finished /\ (Step \/ (~AtOnce /\ (Skip \/ Blur \/ Late1 \/ Count \/ Nudge \/ Fade \/ Differ \/ Extra \/ Jump))) /\ Marks
TraceSpec == TraceInit /\ [][TraceNext]_tv
\* What can no longer matter must not keep two states apart:
\* - times after the recording, or so long ago that no tolerance reaches them,
\* - what a request was that is decided for good, and counters of identities,
\* - the cause of a refusal, which the lab checks in the text of the answer,
\* - the observer, which is switched off.
Near(u) == IF u>Rec.last+First THEN -1 ELSE IF t-u<Sec THEN u ELSE 0
Kept(i) == [Absent EXCEPT !.state=r[i].state, !.sent=r[i].sent,
             !.named=r[i].state="bad" /\ r[i].named, !.value=IF r[i].state="bad" THEN r[i].value ELSE None,
             !.left=r[i].state="in" /\ r[i].left, !.since=IF r[i].state="in" THEN Near(r[i].since+L) ELSE 0,
             !.was=~Quiet(i) /\ r[i].was, !.chal=r[i].chal /\ ~Decided(i),
             !.used=IF Denied(i) /\ r[i].used=x.tid THEN 1 ELSE 0]
View == <<[x EXCEPT !.r=[i \in Ids |-> Kept(i)],
                    !.a.since=IF ~a.active THEN 0 ELSE IF a.sent THEN Near(@+L) ELSE @,
                    !.a.healthyStart=FALSE, !.a.starter=IF Allows("burst-attempts") THEN @ ELSE 0, !.a.end=Near(@),
                    !.tgt=[g EXCEPT !.expiry=Near(@), !.replace=Near(@)],
                    !.ticket=Near(@), !.tfrom=IF x.ticket>t /\ x.ticket<=Rec.last+First THEN @ ELSE 0,
                    !.openUntil=IF t-@<Sec THEN @ ELSE 0, !.resume=Near(@), !.free=Near(@),
                    !.auth=0, !.seq=0, !.tid=0, !.late=FALSE],
          [tkt EXCEPT !.old=IF t-tkt.at<Sec THEN @ ELSE 0, !.at=IF t-@<Sec THEN @ ELSE 0],
          IF over.t<t-Soon THEN 0 ELSE over.t, IF t=fin THEN over.lead ELSE 0, t-fin<Sec /\ over.named, IF t-shut<Sec THEN shut ELSE 0,
          rec,idx,fed,sent,cur,tally,Near(fin),got,drift,x.wake /\ event="Plain407">>

\* One worker, so that a register belongs to all states. Prints the last moment
\* that some behaviour reached: what was due then has no explanation. Then the
\* known differences that the first complete behaviour has used.
All == 2000000000
Reached == IF Finished THEN All ELSE t
ASSUME \A i \in 1..Len(Recs) : TLCSet(i,-1)
Report == IF Reached>TLCGet(rec)
          THEN /\ TLCSet(rec,Reached) /\ PrintT(<<"explained",rec,Reached,All>>)
               /\ Finished => PrintT(<<"used",rec,drift \cap Rec.known>>)
          ELSE TRUE
Open1 == TLCGet(rec)<All \/ Finished
=============================================================================
