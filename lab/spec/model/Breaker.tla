----------------------------- MODULE Breaker -----------------------------
EXTENDS Integers, Sequences, FiniteSets, TLC

\* Tries, Pause: the limit on password proofs (15), 0 is off. Span: how long the
\* KDC lets a service ticket last. "shared": as long as the TGT it came from.
\* "any": that, or two ticks. "none": it ends within the tick, so that the next
\* request needs another. Fixed: no TGT can be renewed.
CONSTANTS N, C, L, Tries, Pause, Clients, Horizon, Span, Fixed, Mode, Live, Fault, Menu, Plan
VARIABLES x, event, detail, audit, violation
vars == <<x,event,detail,audit,violation>>

Ids == 1..Clients
Values == {"P","Q"}
Kdcs == {"primary","other"}
None == "-"
Min(a,b) == IF a < b THEN a ELSE b
Longest(S) == CHOOSE w \in S : \A z \in S : w >= z
Empty == [since |-> 0, starter |-> 0, sent |-> FALSE, value |-> None,
          proof |-> "none", step |-> "idle", dest |-> {}, answer |-> None,
          from |-> None, had |-> FALSE, active |-> FALSE, refresh |-> FALSE,
          healthyStart |-> FALSE, newTgt |-> FALSE, asked |-> FALSE,
          grant |-> FALSE, fatal |-> FALSE, rejected |-> FALSE, mine |-> 0,
          \* 6. The TGT was due at the admission. The login brought none. 3. Something
          \* went wrong. 10. End of the granted ticket.
          due |-> FALSE, over |-> FALSE, trouble |-> FALSE, end |-> 0,
          \* 3. The proxy looks for a KDC.
          seek |-> FALSE,
          \* 13. The last message was answered with error 6, 7 or 23.
          named |-> FALSE]
NoTgt == [expiry |-> 0, replace |-> 0, renewed |-> FALSE,
          served |-> FALSE, doubted |-> FALSE, id |-> 0]
Life == IF Mode="long" THEN 18 ELSE 6
NewTgt(t,id) == [NoTgt EXCEPT !.expiry=t+Life, !.replace=t+5*(Life \div 6), !.id=id]
Absent == [state |-> "absent", since |-> 0, left |-> FALSE, half |-> FALSE,
           \* 13. What its attempt read last as the value, and how that attempt ended.
           value |-> None, named |-> FALSE, local |-> FALSE, was |-> FALSE, used |-> 0, chal |-> FALSE,
           sent |-> 0, finals |-> 0, method |-> "connect"]
Initial == [now |-> 0, count |-> 0, openUntil |-> 0, a |-> Empty,
            configured |-> "P", marked |-> None, tgt |-> NoTgt, ticket |-> 0, tfrom |-> 0, foreign |-> 0, viaHome |-> FALSE,
            r |-> [i \in Ids |-> Absent], tunnel |-> [i \in Ids |-> TRUE],
            corrected |-> FALSE, cache |-> FALSE, seq |-> 0, auth |-> 0, late |-> FALSE, pc |-> 0,
            \* 6,15,16. A refresh is due now. End of its pause. Identity of the
            \* service ticket. Sendings of proofs and when they are forgotten.
            wake |-> FALSE, resume |-> 0, tid |-> 0, proofs |-> 0, free |-> 0]
MenuHas(n) == Menu={} \/ n \in Menu
\* 16. The method of each client is fixed before its request arrives. Clients are
\* interchangeable, so the plain ones are the last.
Init == /\ \E k \in (IF ~Live /\ MenuHas("Plain407") THEN 0..Clients ELSE {Clients}) :
              x = [Initial EXCEPT !.r=[i \in Ids |->
                    [Absent EXCEPT !.method=IF i<=k THEN "connect" ELSE "plain"]]]
        /\ event = "Init" /\ detail = <<>>
        /\ audit = [out |-> 0, client |-> FALSE, proofs |-> 0, first |-> None, replica |-> FALSE,
                    wire |-> FALSE, service |-> FALSE, expected |-> None,
                    accepted |-> FALSE, reject |-> None, retired |-> {}, renew |-> {}, seen |-> {},
                    starts |-> <<>>, total |-> 0, owed |-> {}, told |-> {}, ask |-> FALSE,
                    hold |-> 0, early |-> FALSE, pause |-> 0, missing |-> FALSE,
                    tries |-> 0, added |-> 0, until |-> 0, due |-> FALSE, old |-> 0,
                    loginBad |-> FALSE, bad |-> FALSE, given |-> 0,
                    \* 13. The value read last and the KDC's last word, then the same at the end.
                    val |-> None, last |-> FALSE, endVal |-> None, endLast |-> FALSE, empty |-> FALSE]
        /\ violation = "ok"
a == x.a
r == x.r
t == x.now
g == x.tgt
Open == x.openUntil > t
Stopped == Mode # "cache" /\ x.configured = x.marked /\ x.marked # None
Usable == g.expiry > t
Held == x.ticket > t
Waiting == {i \in Ids : r[i].state = "in"}
\* "retry" is reached by planted faults only. "again" has met a 407 (16).
Pending == {i \in Ids : r[i].state \in {"ok","bad","retry","again"}}
Expired == a.active /\ t-a.since >= L
Early == {"Refresh","Replace"}
StartNames == Early \cup {"Admission","Probe","Readmit"}
EndNames == {"Failure","Success","Void","Withdrawal","Timeout","Cancel"}
Proofs == {"Proof","PrimaryProof","ExtraProof"}
Packets == Proofs \cup {"AS","Copy","TGS","ForeignTGS","Renew","Resend","AfterEnd"}
Healthy == Mode \in {"good","fast"} \/ (Mode = "repair" /\ x.configured = "Q")
Barred(v) == v \notin Values \/ (v=x.marked /\ Fault#"repeat")
\* 4,5. Only an actual second reading can newly bar a pending proof.
\* 15. The limit bars a login that has not made its proof.
Spent == Tries>0 /\ x.proofs>=Tries
MustStop == a.active /\ Mode#"cache" /\ ~Usable /\ x.foreign<=t /\ ~a.grant
            /\ (Barred(a.value) \/ (Spent /\ a.proof="none"))
\* 6,16. A refresh may start at all, has something to do, and is due by age.
MayRefresh == /\ Mode#"cache" /\ ~a.active /\ ~Open
              /\ (x.resume<=t \/ Fault="noPause")
CanLogin == ~Barred(x.configured) /\ ~Spent
CanRenew == Usable /\ ~g.renewed /\ ~Fixed
\* 6. Due also after the end of the TGT, an early end that the proxy chose included.
Due == Mode#"cache" /\ (~Usable \/ g.replace<=t)
Aged == MayRefresh /\ Due /\ (CanLogin \/ CanRenew)
Refused(i) == MayRefresh /\ (Usable \/ CanLogin) /\ Held /\ ~r[i].was /\ r[i].used=x.tid
NextCount == Min(N,x.count+1)

(***************************************************************************
 Independent observers. 'n' is the event, 'd' its wire data, 'y' the
 proposed successor. Identities on the wire abstract equality, not bytes.
 In cyclic liveness runs the unbounded history components are projected out.
 ***************************************************************************)
Observe(n,d,y) ==
 CASE n \in StartNames ->
        [audit EXCEPT !.out=@+1, !.client=n#"Refresh", !.early=n \in Early, !.added=0,
           !.missing=Mode#"cache" /\ x.configured \notin Values /\ ~Usable /\ x.foreign<=t,
           !.tries=IF t>=audit.until THEN 0 ELSE @, !.proofs=0, !.first=None, !.replica=FALSE,
           !.wire=FALSE, !.service=FALSE,
           !.due=~Live /\ Due, !.old=g.id, !.loginBad=FALSE, !.bad=FALSE, !.given=0,
           !.val=x.configured, !.last=FALSE,
           !.total=IF Live THEN 0 ELSE @+1,
           !.starts=IF Live THEN <<>> ELSE Append(@,t)]
 [] n \in {"Join","Rejoin"} -> [audit EXCEPT !.client=TRUE]
 [] n \in Packets ->
        [audit EXCEPT !.wire=TRUE, !.last=FALSE,
          !.val=IF n="Proof" THEN d[2] ELSE @,
          !.tries=IF Tries>0 /\ n \in Proofs \cup {"Copy"} THEN @+1 ELSE @,
          !.added=IF Tries>0 /\ n \in Proofs \cup {"Copy"} THEN @+1 ELSE @,
          !.proofs=IF n \in Proofs THEN @+1 ELSE @,
          !.first=IF n="Proof" THEN d[2] ELSE @,
          !.renew=IF n="Renew" /\ ~Live THEN @ \cup {d[2]} ELSE @]
 [] n="Read" /\ d[1]="service" -> [audit EXCEPT !.service=TRUE, !.given=IF Live THEN 0 ELSE y.a.end,
                                            !.bad=@ \/ ~y.a.grant]
 [] n="Read" /\ d[1]="24" ->
        [audit EXCEPT !.reject=audit.first,
                       !.replica=d[2]="other" /\ audit.proofs=1, !.loginBad=TRUE, !.bad=TRUE]
 [] n="Read" /\ d[1]="accept" ->
        [audit EXCEPT !.reject=None, !.accepted=TRUE,
           !.tries=IF Tries>0 THEN @-1 ELSE @, !.added=IF Tries>0 THEN @-1 ELSE @]
 [] n="Read" /\ d[1] \in {"20","32"} /\ g.id#0 /\ ~Live /\ Mode # "cache" ->
        [audit EXCEPT !.retired=@ \cup {g.id}, !.bad=TRUE]
 [] n="Bar" -> [audit EXCEPT !.val=d[1]]
 [] n="Read" /\ d[1] \in {"20","32","31","44","decline","error","named"} ->
        [audit EXCEPT !.last=d[1]="named", !.bad=TRUE, !.loginBad=@ \/ a.step \in {"as","proof"}]
 \* 3,6. Silence is no good answer, and the way that it ended has brought none.
 [] n="Abandon" -> [audit EXCEPT !.bad=TRUE, !.loginBad=@ \/ a.step \in {"as","proof"}]
 [] n="Tick" /\ Live -> [audit EXCEPT !.until=IF @<=t+1 THEN 0 ELSE @-(t+1-y.now)]
 [] n \in EndNames ->
        [audit EXCEPT !.out=@-1, !.endVal=audit.val, !.endLast=audit.last, !.empty=Mode="cache" /\ n="Void",
           !.val=None, !.last=FALSE,
           !.expected=IF audit.reject # None THEN audit.reject ELSE IF audit.accepted THEN None ELSE @,
           !.reject=None, !.accepted=FALSE,
           !.total=IF n="Success" THEN 0 ELSE @,
           !.starts=IF n="Success" THEN <<>>
                     ELSE IF n \in {"Withdrawal","Void"} /\ ~Live THEN SubSeq(@,1,Len(@)-1) ELSE @,
           !.owed=IF n="Success" THEN @ \cup Waiting ELSE @,
           !.told=IF n="Success" THEN @ ELSE @ \cup {i \in Waiting : ~(r[i].chal /\ Held)},
           !.hold=IF n="Success" THEN audit.given ELSE @,
           !.pause=IF audit.early /\ ~Live THEN t+C ELSE @,
           !.until=IF audit.added>0 THEN t+Pause ELSE @]
 [] n \in {"Forward","ResendUpstream"} ->
        [audit EXCEPT !.seen=IF Live THEN {} ELSE @ \cup {d[2]},
                       !.owed=@ \ {d[1]}]
 [] n="Refuse" -> [audit EXCEPT !.told=@ \ {d[1]}]
 [] n="EarlyTicket" -> [audit EXCEPT !.hold=0]
 [] OTHER -> audit

Check(n,d,y,b) ==
 LET fail == n \in {"Failure","Timeout"}
     expectedCount == IF fail THEN NextCount ELSE IF n="Success" THEN 0 ELSE x.count
     left == IF fail /\ expectedCount=N THEN C
             ELSE IF Open THEN x.openUntil-t-(IF n="Tick" THEN 1 ELSE 0) ELSE 0
 IN CASE b.out \notin 0..1 \/ (y.a.active # (b.out=1)) -> "S1 overlap"
 [] n \in Packets /\ (Open \/ audit.out=0 \/ Expired) -> "S2 forbidden packet"
 [] n="Proof" /\ (d[2]#x.configured \/ y.a.value#d[2]) -> "S3 stale read"
 [] n="AS" /\ (a.value=audit.expected \/ a.value \notin Values) -> "S3 barred AS"
 [] n \in Proofs /\ (d[2]=audit.expected \/ d[2] \notin Values) -> "S3 stopped proof"
 [] y.marked # b.expected -> "S3 wrong mark"
 [] n \in Proofs /\ (b.proofs>2 \/ (b.proofs=2 /\
       (~audit.replica \/ d[1]#"primary" \/ d[2]#audit.first))) -> "S4 proof budget"
 [] n="Copy" /\ (d[2]#audit.first \/ (b.proofs=2 /\ d[1]#"primary")) -> "S4 copy"
 [] n \in (Proofs \cup {"AS","Copy"}) /\ (Mode="cache" \/
           (Usable /\ t<g.replace /\ ~g.doubted /\ ~(a.asked /\ ~a.newTgt))) -> "S5 login"
 [] n="Refresh" /\ ~audit.ask -> "S5 uncalled"
 [] n="Forward" /\ r[d[1]].state="absent" /\ MenuHas("Refresh") /\ Aged /\ ~y.wake -> "R6 no refresh"
 [] n="Withdrawal" /\ ~audit.client -> "R3 dropped refresh"
 \* 6. By the result. An old TGT is kept only when neither way was open or both failed.
 [] n="Success" /\ audit.due /\ y.tgt.id \in {0,audit.old}
      /\ ~((audit.loginBad \/ Barred(a.value) \/ (Tries>0 /\ audit.tries>=Tries))
           /\ (Fixed \/ ~Usable \/ audit.old \in audit.renew)) -> "R6 not replaced"
 \* 3. Every answer so far was good and none is awaited.
 [] n="Failure" /\ audit.wire /\ ~audit.bad /\ a.step="idle"
      /\ ~Barred(a.value) /\ ~Spent -> "R3 gave up"
 \* 3. It waits for no answer and does nothing.
 [] n="Tick" /\ a.active /\ a.step="idle" /\ a.answer=None /\ ~a.seek -> "R3 idle"
 \* 3. An answer to a message that the proxy no longer waits for.
 [] n="Late" /\ (y.tgt#g \/ y.marked#x.marked \/ y.proofs#x.proofs \/ y.a#a) -> "R3 late answer"
 \* 6. An answer declined one way to a new TGT, none is awaited, and the other is open.
 [] n="Failure" /\ audit.wire /\ audit.bad /\ a.step="idle" /\ ~a.fatal
      /\ audit.due /\ x.tgt.id \in {0,audit.old}
      /\ (~(audit.loginBad \/ Barred(a.value) \/ (Tries>0 /\ audit.tries>=Tries))
          \/ ~(Fixed \/ ~Usable \/ audit.old \in audit.renew)) -> "R6 way skipped"
 [] \E i \in b.told : y.r[i].state \in {"gone","absent","forwarded"} -> "R2 waiter lost"
 [] \E i \in Ids : y.r[i].sent>(IF y.r[i].method="connect" THEN 2 ELSE 1) -> "R16 sent again"
 [] b.hold>y.now /\ y.ticket<=y.now -> "R10 ticket dropped"
 [] n \in {"Renew","TGS"} /\ d[2] \in audit.retired -> "S6 retired"
 [] n="Renew" /\ d[2] \in audit.renew -> "S6 renewal"
 [] n="Success" /\ ~audit.service -> "S7 no grant"
 [] y.count # expectedCount -> "S7 count"
 [] n="Refuse" /\ r[d[1]].state="absent" /\ ~Open /\ ~(Stopped /\ ~Usable)
        /\ ~(~Usable /\ Tries>0 /\ audit.tries>=Tries /\ t<audit.until)
      -> "R1 missing admission"
 [] n \in StartNames /\ Mode="typed" /\ Stopped /\ ~Usable -> "R1 typed stop"
 [] n \in StartNames /\ Open -> "R1 stale admission"
 [] \E j \in 1..Len(b.starts) :
       Len(b.starts)-j+1 > N + ((y.now-b.starts[j]) \div C) -> "S8 rate"
 [] (y.a.active /\ y.now-y.a.since>L) \/
     (\E i \in Ids : y.r[i].state="in" /\ y.now-y.r[i].since>L) -> "S9 deadline"
 [] n \in {"Void","Withdrawal","Cancel"} /\ audit.wire -> "S10 sent void"
 [] n \in {"Forward","Refuse"} /\ r[d[1]].state \in {"forwarded","refused"}
      -> "S11 duplicate decision"
 [] \E i \in Ids : y.r[i].finals>1 \/
         (y.r[i].state="refused" /\ y.r[i].sent>0 /\ ~y.r[i].chal) -> "S11 refusal or duplicate"
 [] n \in {"Forward","ResendUpstream"} /\ d[2]= <<>> -> "S11 no token"
 [] n \in {"Forward","ResendUpstream"} /\ d[2] \in audit.seen -> "S12 replay"
 [] n#"EndpointClose" /\ (\E i \in Ids : x.tunnel[i] /\ ~y.tunnel[i]) -> "S13 tunnel"
 [] n="Refuse" /\ r[d[1]].method="connect" /\ r[d[1]].chal /\ r[d[1]].sent=1 /\ Held
      -> "R16 no second try"
 [] n \in {"Readmit","Rejoin","Refuse"} /\ d[1] \in audit.owed -> "R2 lost success"
 [] n \in {"Readmit","Rejoin"} /\ d[1] \in audit.told -> "R2 not told"
 [] n \in {"Failure","Timeout"} /\ audit.missing /\ ~audit.wire -> "R8 missing counted"
 [] n \in Early /\ audit.pause>t -> "S14 refresh rate"
 [] n="Read" /\ a.answer="error" /\ y.proofs<x.proofs -> "R15 unearned refund"
 [] n \in Proofs \cup {"Copy"} /\ Tries>0 /\ audit.tries>=Tries -> "R15 proof limit"
 [] n \in {"Join","Replace"} /\ r[d[1]].was -> "R16 second wait"
 [] n="Read" /\ d[1]="service" /\ a.step="foreign" /\ g.id#0 /\
       x.viaHome /\ ~y.tgt.served -> "R7 referral"
 [] n="Read" /\ Mode#"cache" /\ d[1] \in {"20","31","32","44"} /\
       ~g.served /\ ~y.a.fatal -> "R7 unserved"
 [] g.id#0 /\ g.doubted /\ ~y.tgt.doubted /\ y.tgt.id=g.id /\
       n \notin {"AS","Proof"} -> "R7 lost doubt"
 [] a.fatal /\ n \in Packets -> "R7 continued"
 [] n \in {"TGS","Renew"} /\ g.doubted /\ ~Spent /\ a.value#x.marked /\
       a.value \in Values /\ a.proof="none" -> "R7 skipped recovery"
 [] (IF y.openUntil>y.now THEN y.openUntil-y.now ELSE 0) # left -> "R9 cooldown"
 [] n \in {"Admission","Probe","Join","Refuse"} /\ audit.hold>t /\ r[d[1]].state="absent"
      -> "R10 ticket ignored"
 [] n="Refuse" /\ (d[2].status \notin 500..599 \/ d[2].challenge)
      -> "R12 challenge"
 [] n="Refuse" /\ ((d[2].kind="407") # r[d[1]].chal) -> "R13 false cause"
 [] n="Refuse" /\ d[2].kind \notin {"configuration","internal","407"} -> "R13 false cause"
 [] n="Refuse" /\ r[d[1]].chal /\ (d[2].status#502 \/ d[2].retry#-1) -> "R13 after 407"
 \* 13. From the history: somebody has to act, or time can cure it. In cache mode
 \* the library may hide that the cache is empty.
 [] n="Refuse" /\ ~r[d[1]].chal /\
         LET new == r[d[1]].state="absent"
             value == IF new THEN x.configured ELSE audit.endVal
             act == \/ (Mode#"cache" /\ ~Usable /\ (value \notin Values \/ value=audit.expected))
                    \/ (~new /\ audit.endLast)
             either == ~new /\ audit.empty
         IN /\ d[2].status#500 \/ d[2].kind#"configuration" \/ d[2].retry#-1 \/ ~(act \/ either)
            /\ d[2].status#503 \/ d[2].kind#"internal" \/ d[2].retry=-1 \/ act -> "R13 wait or act"
 \* 13. The longest wait that still bars this request, or 1.
 [] n="Refuse" /\ d[2].retry # -1 /\ d[2].retry # Longest({1}
         \cup (IF Open THEN {x.openUntil-t} ELSE {})
         \cup (IF ~Usable /\ Tries>0 /\ audit.tries>=Tries /\ audit.until>t THEN {audit.until-t} ELSE {}))
      -> "R13 retry"
 [] n="Refuse" /\ d[2].leak -> "R14 leak"
 [] OTHER -> "ok"

Safe == violation="ok"
Allowed(n) == /\ Menu={} \/ n \in Menu
              /\ Len(Plan)=0 \/ (x.pc<Len(Plan) /\ n \in Plan[x.pc+1])
Do(n,d,y) ==
 /\ Allowed(n)
 /\ event'=n /\ detail'=IF Live THEN <<>> ELSE d
 /\ x' = IF Len(Plan)=0 THEN y ELSE [y EXCEPT !.pc=@+1]
\* 6. Only these two events may cause an attempt that nobody is in.
 /\ audit'=[Observe(n,d,y) EXCEPT !.ask=~Live /\ n \in {"Forward","Plain407"}]
 /\ violation'=Check(n,d,y,audit')

(***************************************************************************
 One visible arrival and its hidden case decision share a transition (1).
 Rejudgements use the same decision without a second arrival.
 ***************************************************************************)
Member(i) == [r[i] EXCEPT !.state="in", !.was=~Live,
               !.since=IF r[i].state="retry" THEN @ ELSE t]
Start(i) == [Empty EXCEPT !.active=TRUE, !.since=t, !.starter=i,
                 !.healthyStart=Healthy /\ x.configured#x.marked, !.refresh=FALSE, !.had=i#0, !.value=x.configured, !.due=Due]
Admit(i) ==  \* 1 hidden admission, probe or readmission
 LET name == IF r[i].state="retry" THEN "Readmit" ELSE IF x.count=N THEN "Probe" ELSE "Admission"
 IN Do(name,<<i>>,[x EXCEPT !.a=Start(i), !.r[i]=Member(i),
       !.tgt=IF Mode="cache" THEN (IF x.cache THEN NewTgt(t,1) ELSE NoTgt) ELSE @])
Join(i) == \* 1 hidden join
 Do(IF r[i].state="retry" THEN "Rejoin" ELSE "Join",<<i>>,
    [x EXCEPT !.r[i]=Member(i), !.a.had=TRUE])
\* 6(e),16 hidden. The request that causes it was just served, so no other step
\* comes between. The fault starts one from a clock.
Refresh ==
 /\ x.wake \/ (Fault="background" /\ Aged)
 /\ Do("Refresh",<<>>,[x EXCEPT !.a=[Start(0) EXCEPT !.refresh=TRUE], !.wake=FALSE])

\* 2,10,11 visible upstream socket. A fresh pair even for retransmission.
Forward(i,repeat) ==
 LET pair == IF Fault \in {"reuse","coarse"} THEN <<t,0>> ELSE <<t,x.auth+1>>
 IN Do(IF repeat THEN "ResendUpstream" ELSE "Forward",<<i,pair>>,
       [x EXCEPT !.r[i].state="forwarded", !.r[i].sent=@+1, !.r[i].used=x.tid,
          !.wake=r[i].state="absent" /\ Aged /\ MenuHas("Refresh") /\ Fault#"noRefresh",
          !.auth=IF Live THEN 0 ELSE @+1])
\* 2,12-14 visible client socket. 13. The first row that fits.
Refuse(i) ==
 /\ Allowed("Refuse")
 /\ LET new == r[i].state \in {"absent","retry"}
        value == IF new THEN x.configured ELSE r[i].value
        act == \/ (Mode#"cache" /\ ~Usable /\ (value \notin Values \/ value=x.marked) /\ Fault#"hideStop")
               \/ (~new /\ r[i].named /\ Fault#"hideName") \/ (Fault="cryAct" /\ Open)
        tired == ~Usable /\ Spent
        wait == Longest({1} \cup (IF Open THEN {x.openUntil-t} ELSE {}) \cup
                 (IF tired /\ (Fault#"shortRetry" \/ ~Open) THEN {x.free-t} ELSE {}))
        wrong == Fault="407" /\ Open /\ r[i].state="absent"
        row == IF r[i].chal THEN {<<502,"407",-1>>}
               ELSE IF act THEN {<<500,"configuration",IF Fault="waitAct" THEN 1 ELSE -1>>}
               ELSE {<<503,"internal",IF Fault="noRetry" THEN -1 ELSE wait>>}
                    \cup (IF ~new /\ r[i].local /\ Mode="cache" THEN {<<500,"configuration",-1>>} ELSE {})
    IN \E w \in row :
       LET reply == [status |-> IF wrong THEN 407 ELSE w[1], challenge |-> Fault="challenge" \/ wrong,
                     kind |-> IF Fault="blame" THEN "connection_timeout" ELSE w[2],
                     retry |-> IF Fault="zero" /\ Open THEN 0 ELSE w[3],
                     leak |-> Fault="identity"]
       IN Do("Refuse",<<i,reply>>,
             [x EXCEPT !.r[i].state="refused", !.r[i].finals=@+1,
                       !.r[i].sent=IF wrong THEN 1 ELSE @])
Judge(i) == \* 1,2 hidden
 IF Fault="refuseAll" THEN Refuse(i)
 ELSE IF a.active THEN Join(i)
 ELSE IF ((Stopped \/ Spent) /\ ~Usable /\ Fault#"repeat" /\ Fault#"typedStop") \/ (Open /\ Fault#"stale") THEN Refuse(i)
 ELSE Admit(i)
Arrive == \* 1,10 visible client socket
 \E i \in Ids : /\ r[i].state="absent"
                 /\ IF Held /\ Fault#"held" THEN Forward(i,FALSE) ELSE Judge(i)
\* 16 hidden decision after the first 407. The ticket stays held whatever follows.
Again(i) ==
 IF Fault="lazy407" THEN Refuse(i)
 ELSE IF r[i].was /\ Fault#"wait407" THEN (IF Held THEN Forward(i,TRUE) ELSE Refuse(i))
 ELSE IF ~Held THEN Judge(i)
 ELSE IF r[i].used#x.tid THEN Forward(i,TRUE)
 ELSE IF a.active THEN Join(i)
 ELSE IF Refused(i) \/ (Fault="wait407" /\ MayRefresh) THEN
      Do("Replace",<<i>>,[x EXCEPT !.a=[Start(i) EXCEPT !.refresh=TRUE], !.r[i]=Member(i)])
 ELSE Forward(i,TRUE)
Challenge == \* 16 visible upstream socket. The upstream answers 407.
 \E i \in Ids :
   /\ r[i].state="forwarded" /\ r[i].finals=0
   /\ \/ /\ r[i].method="connect" \/ Fault="plainAgain"
         /\ Do("Challenge",<<i>>,[x EXCEPT !.r[i].chal=TRUE,
             !.r[i].state=IF r[i].sent=1 \/ Fault="third407" THEN "again" ELSE "bad",
             !.ticket=IF Fault="drop407" THEN 0 ELSE @])
      \/ /\ r[i].method="plain" \* refused at once and not sent again
         /\ Do("Plain407",<<i>>,[x EXCEPT !.r[i].chal=TRUE, !.r[i].state="bad",
                !.wake=Refused(i) /\ MenuHas("Refresh")])
Direct == \* 10 visible client and direct target, bypasses upstream
 \E i \in Ids : /\ r[i].state="absent"
                 /\ Do("Direct",<<i>>,[x EXCEPT !.r[i].state="direct"])
Settle == \* 2 hidden choice and rejudgement, visible output as above
 \E i \in Pending :
    CASE r[i].state="ok" -> Forward(i,r[i].chal)
      [] r[i].state="bad" -> Refuse(i)
      [] r[i].state="again" -> Again(i)
      [] OTHER -> Judge(i)
Client ==
 \E i \in Ids :
   \/ /\ i \in Waiting /\ ~r[i].left
      /\ \/ /\ ~r[i].half \* 2 visible client socket
            /\ Do("HalfClose",<<i>>,[x EXCEPT !.r[i].half=TRUE])
         \/ Do("Leave",<<i>>,[x EXCEPT !.r[i].left=TRUE]) \* 1,3 visible client socket
   \/ /\ i \in Waiting /\ r[i].left \* 1,3 hidden detection, may never happen
      /\ Do("Notice",<<i>>,[x EXCEPT !.r[i].state="gone"])
   \/ /\ x.tunnel[i] \* 10 visible client or target
      /\ Do("EndpointClose",<<i>>,[x EXCEPT !.tunnel[i]=FALSE])
   \/ /\ r[i].state="forwarded" /\ r[i].finals=0
      /\ Do("Complete",<<i>>,[x EXCEPT !.r[i].finals=1]) \* 10 visible client
   \/ /\ Live /\ r[i].state \in {"refused","forwarded","gone"}
      /\ Do("Recycle",<<i>>,[x EXCEPT !.r[i]=[Absent EXCEPT !.method=@]]) \* hidden fresh identity

(***************************************************************************
 KDC socket. One outstanding exchange. Destinations share the proof identity.
 The first answer read wins. A lost response leaves the exchange outstanding.
 ***************************************************************************)
Ready == a.active /\ ~a.grant /\ ~a.fatal /\ a.answer=None
Login == /\ Mode#"cache" /\ (~Spent \/ a.proof#"none")
         /\ (~Usable \/ t>=g.replace \/ Fault="login407" \/ g.doubted \/ (a.asked /\ ~a.newTgt))
         /\ ~Barred(a.value)
Send(n,k,v,step) ==
 Do(n,<<k,v>>,[x EXCEPT !.a.sent=TRUE, !.a.named=FALSE, !.a.step=step, !.a.dest={k}, !.a.seek=FALSE,
     !.a.value=IF n="Proof" THEN v ELSE @,
     !.a.proof=CASE n="Proof" -> "pending"
                 [] n="PrimaryProof" -> "primary"
                 [] OTHER -> @,
     !.a.asked=IF n \in {"AS","Proof"} THEN TRUE ELSE @,
     !.tgt.doubted=IF n \in {"AS","Proof"} \/ Fault="clearOnReuse" THEN FALSE ELSE @,
     !.tgt.renewed=IF n="Renew" THEN TRUE ELSE @,
     !.proofs=IF n \in Proofs /\ Tries>0 THEN @+1 ELSE @,
     !.a.mine=IF n \in Proofs /\ Tries>0 THEN @+1 ELSE @])
AS == \* 4,6 visible KDC
 /\ Ready /\ Login /\ a.step="idle"
 /\ \/ /\ a.proof="none" /\ ~a.asked
       /\ \E k \in Kdcs : Send("AS",k,None,"as")
    \/ /\ a.proof="replica" \* 4(b), optional challenge from the primary
       /\ Send("AS","primary",None,"as")
Proof == \* 4,5,6 visible KDC. Omitting the initial AS is a SHOULD departure.
 /\ Ready /\ Login /\ a.step="idle" /\ a.proof="none"
 /\ LET v == IF Fault="admissionOnly" THEN a.value ELSE x.configured
    IN IF Barred(v) THEN Do("Bar",<<v>>,[x EXCEPT !.a.value=v])
       ELSE \E k \in Kdcs : Send("Proof",k,v,"proof")
PrimaryProof == \* 4(b) visible KDC
 /\ Ready /\ Login /\ ~Spent /\ a.step="idle" /\ a.proof="replica"
 /\ Send("PrimaryProof",IF Fault="retryReplica" THEN "other" ELSE "primary",
         IF Fault="retryValue" THEN (IF a.value="P" THEN "Q" ELSE "P") ELSE a.value,"proof")
Copy == \* 3,4 visible KDC
 /\ Ready /\ a.step="proof" /\ (~Spent \/ Fault="copyFree")
 /\ \E k \in (IF a.proof="primary" /\ Fault#"copyReplica" THEN {"primary"} ELSE Kdcs) :
       Do("Copy",<<k,a.value>>,[x EXCEPT !.a.dest=@ \cup {k},
          !.proofs=IF Tries>0 /\ Fault#"copyFree" THEN @+1 ELSE @,
          !.a.mine=IF Tries>0 /\ Fault#"copyFree" THEN @+1 ELSE @])
Resend == \* 3,6 visible KDC, same logical presentation
 /\ Ready /\ a.step \in {"as","renew","tgs","foreign"}
 /\ \E k \in Kdcs : Do("Resend",<<k,a.step>>,[x EXCEPT !.a.dest=@ \cup {k}])
\* 6. The old TGT serves only when the login and the renewal have brought none.
OldAllowed == /\ a.over \/ Barred(a.value) \/ (Spent /\ a.proof="none")
              /\ g.renewed \/ Fixed
MayAsk == /\ Ready /\ a.step="idle" /\ Usable
          /\ (~g.doubted \/ Spent \/ a.proof#"none" \/
              a.value=x.marked \/ a.value \notin Values \/ Fault="ignore31")
CanUse == MayAsk /\ (~a.due \/ a.newTgt \/ OldAllowed \/ Fault="emptyRefresh")
TGS == \* 6,7 visible KDC
 /\ CanUse /\ \E k \in Kdcs : Send("TGS",k,g.id,"tgs")
Renew == \* 6 visible KDC
 /\ MayAsk /\ ~Fixed /\ t>=g.replace /\ (~g.renewed \/ Fault="renewAgain") /\ Mode#"cache"
 /\ \E k \in Kdcs : Send("Renew",k,g.id,"renew")
ForeignTGS == \* 7 visible KDC. Optional referral ticket, one other realm.
 /\ Ready /\ a.step="idle" /\ x.foreign>t
 /\ (~a.due \/ a.newTgt \/ ~Usable \/ OldAllowed)
 /\ \E k \in Kdcs : Send("ForeignTGS",k,0,"foreign")
SendNext == AS \/ Proof \/ PrimaryProof \/ TGS \/ Renew \/ ForeignTGS
ReplySet ==
 CASE a.step="as" -> {"25","grantAS"}
 [] a.step="proof" -> {"accept","24","25"}
 [] a.step="foreign" -> {"service"}
 [] a.step="tgs" -> {"referral","service","20","32","31","44"}
 [] a.step="renew" -> {"renewed","decline","20","32","31","44"}
 [] OTHER -> {}
ReplyName(code) ==
 CASE code="25" -> "Preauth"
 [] code="grantAS" -> "GrantAS"
 [] code="accept" -> "Accept"
 [] code="24" -> "Reject"
 [] code="referral" -> "Referral"
 [] code="service" -> "GrantService"
 [] code="renewed" -> "Renewed"
 [] code="decline" -> "Decline"
 [] code \in {"20","32","31","44"} -> "RefuseTGT"
 [] code="named" -> "NamedError"
 [] OTHER -> "OtherError"
Answer == \* 3-8 visible KDC socket
 /\ Ready /\ a.step#"idle"
 /\ \E k \in a.dest, code \in (IF Healthy THEN ReplySet \cap {"25","accept","service","renewed"}
                              ELSE ReplySet \cup {"error","named","52"}) :
      Do(ReplyName(code),<<code,k>>,[x EXCEPT !.a.answer=code, !.a.from=k])
Lost == \* 3,5 lab only, invisible to proxy
 /\ Ready /\ a.step="proof" /\ ~Healthy
 /\ \E k \in a.dest, code \in {"24","accept"} : Do("Lost",<<code,k>>,[x EXCEPT !.a.dest=@ \ {k}])
Silence == \* 3 KDC absence. Tick needs no reply.
 /\ Ready /\ a.step#"idle" /\ ~Healthy /\ Do("Silence",<<>>,x)
Late == \* 3 visible KDC, hidden discard
 /\ x.late /\ Do("Late",<<>>,[x EXCEPT !.late=FALSE,
      !.marked=IF Fault="lateMark" THEN a.value ELSE @,
      !.tgt=IF Fault="lateGrant" THEN NewTgt(t,x.seq+1) ELSE @])
Seek == \* 3 hidden. The proxy looks for a KDC before its next message.
 /\ Ready /\ a.step="idle" /\ ~a.seek /\ Do("Seek",<<>>,[x EXCEPT !.a.seek=TRUE])
\* 3,6 hidden. The proxy has waited long enough for the answer to a login or a
\* renewal, and the attempt goes on with what else it may do. The message stays
\* sent: its proof is the one of this attempt and stays on the count.
Abandon ==
 /\ Ready /\ a.step \in {"as","proof","renew"} /\ Mode#"fast"
 /\ Do("Abandon",<<a.step>>,[x EXCEPT !.a.step="idle", !.a.dest={}, !.a.trouble=TRUE, !.late=TRUE,
      !.a.over=@ \/ a.step \in {"as","proof"},
      !.a.proof=IF a.step#"proof" THEN @ ELSE IF Fault="proveAgain" THEN "none" ELSE "other",
      !.proofs=IF a.step="proof" /\ Tries>0 /\ Fault="refundLost" THEN @-1 ELSE @,
      !.a.mine=IF a.step="proof" /\ Tries>0 /\ Fault="refundLost" THEN @-1 ELSE @])
\* 10. A ticket ends with the TGT that it came from, or earlier.
From == IF a.step="foreign" THEN x.foreign ELSE g.expiry
Ends == IF a.answer#"service" THEN {0} ELSE
        CASE Span="none" -> {t} [] Span="any" -> {Min(t+2,From),From} [] OTHER -> {From}
ReadResult(code,end) ==
 LET base == [x EXCEPT !.a.answer=None, !.a.from=None, !.a.dest={}, !.a.step="idle",
        !.a.trouble=@ \/ code \in {"24","20","32","31","44","decline","error","named"}, !.a.named=code="named",
        !.a.over=@ \/ (a.step \in {"as","proof"} /\ code \in {"24","error","named"})]
     fresh == IF Live THEN 1 ELSE x.seq+1
 IN CASE code \in {"accept","renewed","grantAS"} ->
      [base EXCEPT !.tgt=NewTgt(t,fresh), !.viaHome=FALSE, !.seq=fresh, !.a.newTgt=TRUE,
        !.a.proof=IF code="accept" THEN "accepted" ELSE @,
        !.a.rejected=IF code="accept" THEN FALSE ELSE @,
        !.proofs=IF code="accept" /\ Tries>0 THEN (IF Fault="refundAll" THEN 0 ELSE @-1) ELSE @,
        !.a.mine=IF code="accept" /\ Tries>0 THEN @-1 ELSE @,
        !.marked=IF code="accept" /\ Fault="liftOnRead" THEN None ELSE @,
        !.count=IF Fault="tgtReset" THEN 0 ELSE @]
 [] code="24" ->
      [base EXCEPT !.a.rejected=TRUE, !.marked=IF Fault="setOnRead" THEN a.value ELSE @,
        !.a.proof=IF a.proof="primary" THEN "primaryRejected"
                 ELSE IF a.from="other" THEN "replica" ELSE "rejected"]
 [] code="referral" -> [base EXCEPT !.foreign=From, !.viaHome=g.id#0]
 [] code="service" /\ From<=t -> [base EXCEPT !.a.trouble=TRUE]
 [] code="service" -> [base EXCEPT !.a.grant=TRUE, !.a.end=end,
         !.tgt.served=@ \/ (g.id#0 /\ (a.step="tgs" \/
             (x.viaHome /\ Fault#"ignoreReferral")))]
 [] Mode="cache" /\ code \in {"20","32","31","44"} -> [base EXCEPT !.a.fatal=TRUE]
 [] code \in {"20","32","31","44"} ->
      [base EXCEPT !.tgt=IF code \in {"20","32"} THEN (IF Fault="retired" THEN g ELSE NoTgt)
                          ELSE [g EXCEPT !.doubted=TRUE],
        !.a.fatal=~g.served /\
                  ~(Fault="renewBypass" /\ a.step="renew")]
 [] a.step="foreign" -> [base EXCEPT !.foreign=0]
 [] code="52" \/ (code="25" /\ a.step="proof") -> [x EXCEPT !.a.answer=None, !.a.from=None]
 [] code="25" -> base
 [] code="error" /\ a.step="proof" /\ Fault="refundBad" ->
      [base EXCEPT !.a.proof="other", !.proofs=@-1, !.a.mine=@-1]
 [] OTHER -> [base EXCEPT !.a.proof=IF a.step="proof" THEN "other" ELSE @]
Read == \* 3-8 hidden read, retirement and grant
 /\ a.answer#None /\ ~Expired
 /\ \/ \E e \in Ends : Do("Read",<<a.answer,a.from>>,ReadResult(a.answer,e))
    \/ /\ a.answer="referral"
       /\ Do("Read",<<a.answer,a.from>>,[ReadResult(a.answer,0) EXCEPT !.foreign=0])

(***************************************************************************
 Ends. Membership is frozen until all the resulting decisions are made.
 ***************************************************************************)
Disposition(i,n) ==
 IF i \notin Waiting THEN r[i] ELSE
 [r[i] EXCEPT !.value=a.value, !.named=a.named, !.local=n="Void", !.state =
    CASE n="Success" /\ Fault="dropGrant" -> "gone"
      [] n="Success" -> IF Fault="serial" /\ i#a.starter THEN "retry" ELSE "ok"
      [] n \in {"Failure","Timeout"} /\ Fault="again" /\ i#a.starter -> "retry"
      [] n="Failure" /\ Fault="loseWaiter" /\ i#a.starter -> "gone"
      \* 16. A second try needs no new ticket while the old one is usable.
      [] r[i].chal /\ Held /\ Fault#"refuseKept" -> "ok"
      [] OTHER -> "bad"]
Finish(n) ==
 LET failure == n \in {"Failure","Timeout"}
     trip == failure /\ NextCount >= (IF Fault="early" THEN N-1 ELSE N) /\ Fault#"never"
     stop == IF Fault="configured" THEN x.configured ELSE a.value
 IN Do(n,<<>>,[x EXCEPT
      !.r=[i \in Ids |-> Disposition(i,n)],
      !.count=IF (failure /\ Fault#"skipBad") \/ (Fault="wrongRow" /\ a.rejected) THEN NextCount ELSE IF n="Success" THEN 0 ELSE @,
      !.openUntil=IF trip THEN t+C ELSE @,
      !.marked=CASE a.rejected -> IF Fault="successUnmarks" /\ n="Success" THEN @ ELSE stop
                   [] a.proof="accepted" -> None
                   [] OTHER -> @,
      !.tgt.doubted=IF Fault="forgetDoubt" THEN FALSE ELSE @,
      !.ticket=IF n="Success" THEN (IF Fault="noHold" THEN t ELSE a.end) ELSE @,
      !.tfrom=IF n="Success" THEN t ELSE @,
      !.tid=IF n="Success" /\ ~Live THEN @+1 ELSE @,
      !.resume=IF a.refresh THEN t+C ELSE @,
      !.proofs=IF a.mine=0 /\ t>=x.free /\ Fault#"foreverSpent" THEN 0 ELSE @,
      !.free=IF a.mine>0 THEN t+Pause ELSE @,
      !.tunnel=IF trip /\ Fault="tunnel" THEN [i \in Ids |-> FALSE] ELSE @,
      !.late=@ \/ (a.step#"idle"), !.a=Empty])
Success == a.grant /\ Finish("Success") \* 2,8 hidden
\* 6. A way to a new TGT that this attempt has not tried and may try.
WayOpen == a.due /\ ~a.newTgt /\
  ((~a.over /\ ~Barred(a.value) /\ (~Spent \/ a.proof#"none")) \/ (CanRenew /\ Mode#"cache"))
Failure == \* 3,7,8 hidden. Discovery, an error, or giving up on an answer.
 \* An attempt that got only good answers goes on.
 /\ a.active /\ ~a.grant /\ (Mode#"fast" \/ Fault="giveUp")
 /\ (~a.sent \/ a.step#"idle" \/ (a.trouble /\ (~WayOpen \/ Fault="skipWay")) \/ Barred(a.value) \/ Spent \/ Fault="giveUp")
 /\ Finish("Failure")
Void == \* 3,8 hidden known local or opaque cause
 /\ a.active /\ ~a.sent /\ ~Healthy /\ Finish("Void")
Withdrawal == \* 3 hidden. A refresh that nobody joined is not withdrawn.
 /\ a.active /\ ~a.sent /\ (a.had \/ Fault="dropRefresh") /\ Waiting={} /\ Finish("Withdrawal")
Timeout == \* 3 hidden
 /\ Expired /\ ((~a.sent /\ Finish("Void")) \/ Finish("Timeout"))

\* 3,5,9,10 lab and clocks. Cyclic runs translate timestamps by two
\* at every second tick. Only differences survive, including past origins.
Shift(z,delta) == IF z<=t+1 THEN 0 ELSE z-delta
Pass(delta) ==
 [x EXCEPT !.now=t+1-delta, !.openUntil=Shift(@,delta),
    !.ticket=Shift(@,delta), !.tfrom=IF Live THEN 0 ELSE @, !.foreign=Shift(@,delta), !.resume=Shift(@,delta),
    !.free=Shift(@,delta), !.proofs=IF ~a.active /\ x.free<=t+(IF Fault="shortPause" THEN 2 ELSE 1) /\ Fault#"foreverSpent" THEN 0 ELSE @,
    !.tgt=IF g.expiry<=t+1 THEN NoTgt
          ELSE [g EXCEPT !.expiry=@-delta, !.replace=Shift(@,delta)],
    !.a.since=IF a.active THEN @-delta ELSE 0,
    !.r=[i \in Ids |-> [r[i] EXCEPT !.since=IF i \in Waiting THEN @-delta ELSE 0]]]
Tick ==
 /\ Live \/ t<Horizon
 /\ ~(Mode="fast" /\ a.active)
 /\ ~(a.active /\ a.step="idle" /\ a.answer=None /\ ~a.seek) \/ Fault="dawdle" \* 3
 /\ Do("Tick",<<>>,Pass(IF Live /\ t=1 THEN 2 ELSE 0))
Sleep == \* 9 lab only. A counted sleep is ordinary Tick.
 Do("Sleep",<<>>,x)
ClockStep == \* 9 lab only
 Do("ClockStep",<<>>,[x EXCEPT !.openUntil=IF Fault="clock" /\ Open THEN @+2 ELSE @])
File == \* 1,5 lab only. Empty and unreadable are distinct from P and Q.
 /\ Mode \notin {"cache","typed","good","fast"}
 /\ \E p \in (IF Mode="repair" THEN {"Q"} ELSE Values \cup {"empty","unreadable"}) :
       Do("File",<<p>>,[x EXCEPT !.configured=p,
           !.corrected=@ \/ (Mode="repair" /\ Stopped /\ p="Q"),
           !.proofs=IF Fault="editTries" THEN 0 ELSE @,
           !.marked=IF Fault="editClears" THEN None ELSE @])
Kinit == \* 7,9 lab only
 /\ Mode="cache" /\ \E present \in BOOLEAN : Do("Kinit",<<present>>,[x EXCEPT !.cache=present])
EarlyEnd == \* 6,10 hidden stop using a ticket at most one sixth early
 \/ /\ Usable /\ t>=g.replace /\ a.step \notin {"renew","tgs"}
    /\ Do("EarlyTGT",<<>>,[x EXCEPT !.tgt=NoTgt])
 \/ /\ Held /\ x.ticket-t<=(x.ticket-x.tfrom) \div 6 /\ Do("EarlyTicket",<<>>,[x EXCEPT !.ticket=0])

Mutants ==
 \/ /\ Fault="cancel" /\ a.active /\ a.sent /\ Waiting={} /\ Finish("Cancel")
 \/ /\ Fault="extra" /\ a.proof="rejected" /\ Ready
    /\ Send("ExtraProof","primary",a.value,"proof")
 \/ /\ Fault="after" /\ ~a.active /\ x.late /\ Do("AfterEnd",<<>>,x)
 \/ /\ Fault="overlap" /\ a.active /\ \E i \in Ids : r[i].state="absent" /\ Admit(i)

 \* 7(b) fault. Ignore the required end and start replacing this fresh TGT.
BadReplace == a.fatal /\
    ((Fault="replaceNew" /\ Send("AS","primary",None,"as")) \/
     (Fault="retired" /\ Send("TGS","primary",g.id,"tgs")))

Ordinary == Arrive \/ Direct \/ Refresh \/ Challenge \/ Client \/ SendNext \/ Copy \/ Resend
            \/ Answer \/ Lost \/ Silence \/ Seek \/ Abandon \/ Late \/ Read \/ Failure \/ Void
            \/ Withdrawal \/ Tick \/ Sleep \/ ClockStep \/ File \/ Kinit
            \/ EarlyEnd \/ Mutants
\* 1-4,7. Urgent steps block time. Same-instant arrivals may join before an end.
Next ==
 IF x.wake THEN Refresh
 ELSE IF Pending#{} THEN Settle \/ Arrive
 ELSE IF Expired THEN IF Fault="hang" /\ x.count=N THEN Tick ELSE (Timeout \/ Arrive)
 ELSE IF a.grant THEN Success \/ Arrive
 ELSE IF a.fatal THEN Finish("Failure") \/ BadReplace \/ Arrive
 ELSE IF MustStop THEN Finish(IF a.sent \/ Fault="missingFails" THEN "Failure" ELSE "Void") \/ Arrive
 ELSE Ordinary

Spec == Init /\ [][Next]_vars
\* Time and Progress 1-3. The translated clock toggles only on real ticks.
TimeMoves == []<>(t=0) /\ []<>(t=1)
Attempts == a.active ~> ~a.active
Requests == \A i \in Ids : (i \in Waiting \cup Pending) ~>
          (r[i].state \in {"forwarded","refused","gone"} \/ r[i].left)
Closes == Open ~> ~Open
P1 == TimeMoves => Attempts
P2 == TimeMoves => Requests
P3 == TimeMoves => Closes
\* Progress 4-5. Staying clients in these menus. No premature exit qualifies
\* as completing all steps. Observe the last in-time read, before settlement.
Demand == []<><<Arrive>>_vars
Good == Healthy /\ x.configured#x.marked
Timely == a.healthyStart /\ event="Read" /\ audit.service /\ ~Expired /\ Waiting#{}
Forwarded == \E i \in Ids : r[i].state="forwarded"
Conditions == []Good /\ <>Timely
P4 == (TimeMoves /\ Demand) => [](Conditions => <>Forwarded)
\* The KDC answers before the clock moves (Mode "fast"). Nothing is asked of the proxy.
P6 == (TimeMoves /\ Demand) => [](([]Good) => <>Forwarded)
P7 == TimeMoves => (Spent ~> ~Spent) \* 15
P5 == (TimeMoves /\ Demand) => []((x.corrected /\ Conditions) => <>Forwarded)
\* Negated premises. A temporal counterexample is a productive lasso.
Reach1 == ~(TimeMoves /\ <>a.active)
Reach2 == ~(TimeMoves /\ <>(Waiting#{}))
Reach3 == ~(TimeMoves /\ <>Open)
Reach4 == ~(TimeMoves /\ Demand /\ <>Conditions)
Reach6 == ~(TimeMoves /\ Demand /\ <>[]Good)
Reach7 == ~(TimeMoves /\ <>Spent)
Reach5 == ~(TimeMoves /\ Demand /\ <>(x.corrected /\ Conditions))
\* Same controls as round one, now redundant under divergent time.
P1Drain == P1
P2Drain == P2
P3Drain == P3
=============================================================================
