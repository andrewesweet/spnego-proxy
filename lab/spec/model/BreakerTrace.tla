---------------------------- MODULE BreakerTrace ----------------------------
(***************************************************************************
 Does some behaviour of Breaker, with hidden steps, explain a recording?

 `lab trace -area breaker` writes many recordings into one definition of Recs
 and starts TLC once. Each recording is the life of one proxy process. Times
 are in units of 0.1 ms on one clock:

   arr    when request i was sent, 0 if never. The proxy judges it at most
          Soon later, because requests of one instant have no order
   evs    what the environment did, at its exact time: "leave" i, and "answer" c to KDC exchange x. `read` says that the kernel showed
          that the proxy has read it
   files  changes of the password file. A proxy may see one up to `slack` late
   ex     requests to the KDC, at the time when the lab read them. `again` says
          that the same request, or for a proof the same proof, came before.
          `read` is that of the answer
   last   the last moment of the recording
   out    what became of request i: "ok" (its token reached the upstream),
          "refused" or "none", and when the lab saw it

 The steps of the proxy are hidden, also those that the lab saw later: a
 request to the KDC or a decision happens at most Sec before it is seen. So
 the lab's own delay is no contradiction, and "at once" is at most 1 s.

 The clock does not tick. It jumps to the next moment at which something is
 due. Every other step is a step of Breaker, except these:

   Skip      an answer that nobody waits for, or a departure after the decision
   Blur      the tolerance of BREAKER-1 and 9 for a request near an opening or
             a closing: it may be let in just after the one or before the other
   Late1     and it may be refused just after the end of a failed attempt or
             just after the closing
   Count     only if the recording asks for it: a refusal counts as a failure.
             That is a known difference to BREAKER-8

 There is one KDC. The proxy cannot know that it is not the primary, so it is.
 The lab's KDC can always be reached. So an attempt fails only after a packet,
 and one without a packet ends only as a withdrawal or for want of a password.
 An answer that the proxy has read counts as read before the end, except at L.
 A proxy that gives up and then still empties the socket would be wronged.
 ***************************************************************************)
EXTENDS Breaker
CONSTANTS Recs, Sec, Soon
VARIABLES rec, idx, fed, sent, cur, tally, fin, must
own == <<rec,idx,fed,sent,cur,tally,fin,must>>
tv == <<vars,own>>
Store == 1000
ASSUME Len(Recs)<Store /\ TLCSet(Store,Recs)
Rec == TLCGet(Store)[rec]
BigLife == 864000000 \* a day. No ticket ends in a recording.
NoPlan == <<>>
Answers == {"Preauth","GrantAS","Accept","Reject","GrantService","Renewed","Decline","RefuseTGT","OtherError"}
Steps == {"Compact"} \cup (StartNames \ {"Refresh"}) \cup (EndNames \ {"Cancel"}) \cup {"AS","Proof","Copy","TGS","Renew","Resend"}
  \cup {"Join","Rejoin","Refuse","RefuseW","Forward","Leave","Notice","Read","Bar","File"} \cup Answers
OneKdc == {"primary"}

Now(k) == idx<Len(Rec.evs) /\ Rec.evs[idx+1].t=t /\ Rec.evs[idx+1].k=k
Ev == Rec.evs[idx+1]
Decided(i) == r[i].state \in {"forwarded","refused","gone"}
Owing == {i \in Ids : Rec.arr[i]#0 /\ ~Decided(i) /\ Rec.out[i].k#"none"}
Coming(i) == r[i].state="absent" /\ Rec.arr[i]#0 /\ Rec.arr[i]<=t
\* Requests with the same outcome can change places. So the one that ended first
\* goes first, and decisions that do not touch each other go by number.
Before(i,j) == Rec.out[i].t<Rec.out[j].t \/ (Rec.out[i].t=Rec.out[j].t /\ i<j)
Like(i,j) == Rec.out[i].k#"none" /\ Rec.out[i].k=Rec.out[j].k
Turn(i) == Coming(i) /\ \A j \in Ids \ {i} : Coming(j) /\ Like(i,j) => Before(i,j)
Next1(i) == \A j \in Pending \ {i} : IF r[i].state="retry" THEN r[j].state="retry" /\ (Like(i,j) => Before(i,j))
                                    ELSE r[j].state="retry" \/ i<j
Finished == idx=Len(Rec.evs) /\ sent=Len(Rec.ex) /\ Owing={}
\* Is the decision k for request i one that the lab saw soon after?
Shown(i,k) == Rec.out[i].k="none" \/ (Rec.out[i].k=k /\ t<=Rec.out[i].t /\ Rec.out[i].t<=t+Sec)

TraceInit == /\ Init /\ rec \in 1..Len(Recs)
             /\ idx=0 /\ fed=0 /\ sent=0 /\ cur={} /\ tally=FALSE /\ fin=-Sec /\ must=FALSE

(***************************************************************************
 Steps of Breaker, bound to the recording.
 ***************************************************************************)
Sends(e,d) ==
 /\ sent<Len(Rec.ex) /\ d[1]="primary"
 /\ LET p == Rec.ex[sent+1] IN
    /\ t<=p.t /\ p.t<=t+Sec
    /\ CASE e="AS" -> p.k="as"
         [] e="Proof" -> p.k="proof" /\ d[2]=p.v
         [] e="Copy" -> p.k="proof" /\ p.again
         [] e="TGS" -> p.k="tgs"
         [] e="Renew" -> p.k="renew"
         [] e="Resend" -> p.k=d[2] /\ p.again
         [] OTHER -> FALSE
 /\ sent'=sent+1 /\ cur'=(IF e \in {"Copy","Resend"} THEN cur ELSE {}) \cup {sent+1}
Bound ==
 LET e == event' d == detail' fresh == r[d[1]].state="absent" IN
 CASE e \in {"Admission","Probe","Join"} -> Turn(d[1]) /\ UNCHANGED <<idx,fed,sent,cur,tally,fin>>
   [] e \in {"Readmit","Rejoin"} -> Next1(d[1]) /\ UNCHANGED <<idx,fed,sent,cur,tally,fin>>
   [] e \in {"Bar","Read"} -> UNCHANGED <<idx,fed,sent,cur,tally,fin>>
   [] e="Notice" -> Rec.out[d[1]].k="none" /\ UNCHANGED <<idx,fed,sent,cur,tally,fin>>
   [] e="Forward" -> Shown(d[1],"ok") /\ (IF fresh THEN Turn(d[1]) ELSE Next1(d[1])) /\ UNCHANGED <<idx,fed,sent,cur,tally,fin>>
   [] e \in {"Refuse","RefuseW"} ->
                     /\ Shown(d[1],"refused") /\ (IF fresh THEN Turn(d[1]) ELSE Next1(d[1])) /\ UNCHANGED <<idx,fed,sent,cur,fin>>
                     /\ tally'=(Rec.count /\ e="Refuse" /\ r[d[1]].state \in {"absent","retry"} /\ ~Open)
   [] e="Leave" -> Now("leave") /\ Ev.i=d[1] /\ idx'=idx+1 /\ UNCHANGED <<fed,sent,cur,tally,fin>>
   [] e="File" -> /\ fed<Len(Rec.files) /\ Rec.files[fed+1].t<=t /\ d[1]=Rec.files[fed+1].v
                  /\ fed'=fed+1 /\ UNCHANGED <<idx,sent,cur,tally,fin>>
   [] e \in Packets -> Sends(e,d) /\ UNCHANGED <<idx,fed,tally,fin>>
   [] e \in EndNames -> /\ (e="Failure" => a.sent /\ ~must /\ \A n \in cur : ~Rec.ex[n].read) /\ (e="Void" => MustStop \/ Expired)
                        /\ cur'={} /\ fin'=IF e \in {"Failure","Timeout"} THEN t ELSE fin
                        /\ UNCHANGED <<idx,fed,sent,tally>>
   [] OTHER -> /\ Now("answer") /\ Ev.x \in cur /\ d= <<Ev.c,"primary">>
               /\ idx'=idx+1 /\ cur'={} /\ UNCHANGED <<fed,sent,tally,fin>>
\* The rate of S8 follows from BREAKER-9 for each attempt. Its own check knows no tolerance.
\* Nothing depends on when such an answer is read, so it is read at once.
AtOnce == must /\ a.answer \in {"25","24","accept","renewed","grantAS"} /\ ~Expired
Step == /\ ~tally /\ IF AtOnce THEN Read ELSE Next
        /\ violation' \in {"ok","S8 rate"} /\ UNCHANGED rec /\ Bound
        /\ must'=IF event' \in Answers THEN Ev.read ELSE must /\ event' \notin EndNames \cup {"Read"}

(***************************************************************************
 The other steps.
 ***************************************************************************)
Only(e,y) == event'=e /\ detail'= <<>> /\ x'=y /\ UNCHANGED <<audit,violation,rec,must>>
Skip == /\ ~tally
        /\ (Now("answer") /\ Ev.x \notin cur) \/ (Now("leave") /\ r[Ev.i].state#"in")
        /\ Only("Skip",x) /\ idx'=idx+1 /\ UNCHANGED <<fed,sent,cur,tally,fin>>
Blur == /\ ~tally /\ Open /\ (\E i \in Ids : Coming(i)) /\ UNCHANGED <<idx,fed,sent,cur,tally,fin>>
        /\ sent<Len(Rec.ex) /\ Rec.ex[sent+1].t<=t+Sec
        /\ x.openUntil-t<=Sec \div 10 \/ t-(x.openUntil-C)<Sec
        /\ Only("Blur",[x EXCEPT !.openUntil=0])
Late1 == /\ ~tally /\ UNCHANGED <<idx,fed,sent,cur,tally,fin>>
         /\ t-fin<Sec \/ (~Open /\ x.openUntil#0 /\ t-x.openUntil<Sec)
         /\ \E i \in Ids : /\ Turn(i) /\ Shown(i,"refused")
                          /\ Only("Late",[x EXCEPT !.r[i].state="refused", !.r[i].finals=1])
Count == /\ tally /\ tally'=FALSE /\ UNCHANGED <<idx,fed,sent,cur,fin>>
         /\ Only("Count",[x EXCEPT !.count=NextCount, !.openUntil=IF NextCount=N THEN t+C ELSE @])

Urgent == tally \/ Pending#{} \/ Due#{} \/ Expired \/ a.grant \/ a.fatal \/ MustStop
Moments ==
 (IF idx<Len(Rec.evs) THEN {Ev.t} ELSE {}) \cup
 (IF sent<Len(Rec.ex) THEN {Rec.ex[sent+1].t} ELSE {}) \cup
 (IF fed<Len(Rec.files) THEN {Rec.files[fed+1].t+Rec.files[fed+1].slack} ELSE {}) \cup
 {Rec.arr[i]+Soon : i \in {j \in Ids : r[j].state="absent" /\ Rec.arr[j]#0}} \cup
 {Rec.out[i].t : i \in Owing} \cup {r[i].since+W : i \in Waiting} \cup
 (IF a.active THEN {a.since+L} ELSE {})
Jump == /\ ~Urgent /\ UNCHANGED <<idx,fed,sent,cur,tally,fin>>
        /\ LET u == CHOOSE m \in Moments : \A n \in Moments : m<=n
           IN u>t /\ Only("Jump",[x EXCEPT !.now=u])

TraceNext == ~Finished /\ (Step \/ (~AtOnce /\ (Skip \/ Blur \/ Late1 \/ Count \/ Jump)))
TraceSpec == TraceInit /\ [][TraceNext]_tv
\* What can no longer matter must not keep two states apart:
\* - when a request or an attempt began, if the recording ends before W or L,
\* - exact ends of tickets that outlive the recording, and counters of identities,
\* - the cause of a refusal, which the lab checks in the text of the answer,
\* - the observer. Breaker keeps its rules in every behaviour, and the lab compares the tokens.
Past(u) == IF t-u<Sec THEN u ELSE 0
Short(u,limit) == IF Rec.last<u+limit THEN 0 ELSE u
View == <<[x EXCEPT !.r=[i \in Ids |-> [Absent EXCEPT !.state=r[i].state, !.left=~Decided(i) /\ r[i].left,
                                        !.since=IF Decided(i) THEN 0 ELSE Short(r[i].since,W)]],
                    !.a.since=Short(@,L), !.a.healthyStart=FALSE,
                    !.tgt=[g EXCEPT !.expiry=IF Usable THEN 1 ELSE 0, !.replace=IF @>t THEN 1 ELSE 0],
                    !.ticket=IF Held THEN 1 ELSE 0, !.openUntil=Past(@),
                    !.auth=0, !.seq=0, !.late=FALSE],
          rec,idx,fed,sent,cur,tally,Past(fin),must>>

\* One worker, so that a register belongs to all states. Prints the last moment
\* that some behaviour reached: what was due then has no explanation.
All == 2000000000
Reached == IF Finished THEN All ELSE t
ASSUME \A i \in 1..Len(Recs) : TLCSet(i,-1)
Report == IF Reached>TLCGet(rec) THEN TLCSet(rec,Reached) /\ PrintT(<<"explained",rec,Reached,All>>) ELSE TRUE
Open1 == TLCGet(rec)<All \/ Finished
=============================================================================
