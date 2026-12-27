----------------------------- MODULE Breaker -----------------------------
EXTENDS Integers, Sequences, FiniteSets, TLC

CONSTANTS N, C, L, W, Clients, Horizon, Holds, Mode, Live, Fault, Menu, Plan
VARIABLES x, event, detail, audit, violation
vars == <<x,event,detail,audit,violation>>

Ids == 1..Clients
Values == {"P","Q"}
Kdcs == {"primary","other"}
None == "-"
Min(a,b) == IF a < b THEN a ELSE b
Empty == [since |-> 0, starter |-> 0, sent |-> FALSE, value |-> None,
          proof |-> "none", step |-> "idle", dest |-> {}, answer |-> None,
          from |-> None, had |-> FALSE, active |-> FALSE, refresh |-> FALSE,
          healthyStart |-> FALSE, newTgt |-> FALSE, asked |-> FALSE,
          grant |-> FALSE, fatal |-> FALSE, rejected |-> FALSE]
NoTgt == [expiry |-> 0, replace |-> 0, renewed |-> FALSE, refreshed |-> FALSE,
          served |-> FALSE, doubted |-> FALSE, id |-> 0]
Life == IF Mode="long" THEN 18 ELSE 6
NewTgt(t,id) == [NoTgt EXCEPT !.expiry=t+Life, !.replace=t+5*(Life \div 6), !.id=id]
Absent == [state |-> "absent", since |-> 0, left |-> FALSE, half |-> FALSE,
           rejected |-> FALSE, local |-> FALSE, silent |-> FALSE, again |-> 0, sent |-> 0, finals |-> 0]
Initial == [now |-> 0, count |-> 0, openUntil |-> 0, a |-> Empty,
            configured |-> "P", marked |-> None, tgt |-> NoTgt, ticket |-> 0, foreign |-> 0, viaHome |-> FALSE,
            r |-> [i \in Ids |-> Absent], tunnel |-> [i \in Ids |-> TRUE],
            corrected |-> FALSE, cache |-> FALSE, seq |-> 0, auth |-> 0, late |-> FALSE, pc |-> 0]
Init == /\ x = Initial /\ event = "Init" /\ detail = <<>>
        /\ audit = [out |-> 0, client |-> FALSE, proofs |-> 0, first |-> None, replica |-> FALSE,
                    wire |-> FALSE, service |-> FALSE, expected |-> None,
                    accepted |-> FALSE, reject |-> None, retired |-> {}, renew |-> {}, seen |-> {},
                    starts |-> <<>>, total |-> 0, owed |-> {}]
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
Due == {i \in Waiting : t-r[i].since >= W}
Pending == {i \in Ids : r[i].state \in {"ok","bad","retry"}}
Expired == a.active /\ t-a.since >= L
StartNames == {"Admission","Refresh","Probe","Readmit"}
EndNames == {"Failure","Success","Void","Withdrawal","Timeout","Cancel"}
Proofs == {"Proof","PrimaryProof","ExtraProof"}
Packets == Proofs \cup {"AS","Copy","TGS","ForeignTGS","Renew","Resend","AfterEnd"}
Healthy == Mode \in {"good","fast"} \/ (Mode = "repair" /\ x.configured = "Q")
Barred(v) == v \notin Values \/ (v=x.marked /\ Fault#"repeat")
\* 4,5. Only an actual second reading can newly bar a pending proof.
MustStop == a.active /\ Mode#"cache" /\ ~Usable /\ x.foreign<=t /\ ~a.grant /\ Barred(a.value)
NextCount == Min(N,x.count+1)

(***************************************************************************
 Independent observers. 'n' is the event, 'd' its wire data, 'y' the
 proposed successor. Identities on the wire abstract equality, not bytes.
 In cyclic liveness runs the unbounded history components are projected out.
 ***************************************************************************)
Observe(n,d,y) ==
 CASE n \in StartNames ->
        [audit EXCEPT !.out=@+1, !.client=n#"Refresh", !.proofs=0, !.first=None, !.replica=FALSE,
           !.wire=FALSE, !.service=FALSE,
           !.total=IF Live THEN 0 ELSE @+1,
           !.starts=IF Live THEN <<>> ELSE Append(@,t)]
 [] n \in {"Join","Rejoin"} -> [audit EXCEPT !.client=TRUE]
 [] n \in Packets ->
        [audit EXCEPT !.wire=TRUE,
          !.proofs=IF n \in Proofs THEN @+1 ELSE @,
          !.first=IF n="Proof" THEN d[2] ELSE @,
          !.renew=IF n="Renew" /\ ~Live THEN @ \cup {d[2]} ELSE @]
 [] n="Read" /\ d[1]="service" -> [audit EXCEPT !.service=TRUE]
 [] n="Read" /\ d[1]="24" ->
        [audit EXCEPT !.reject=audit.first,
                       !.replica=d[2]="other" /\ audit.proofs=1]
 [] n="Read" /\ d[1]="accept" ->
        [audit EXCEPT !.reject=None, !.accepted=TRUE]
 [] n="Read" /\ d[1] \in {"20","32"} /\ g.id#0 /\ ~Live /\ Mode # "cache" ->
        [audit EXCEPT !.retired=@ \cup {g.id}]
 [] n \in EndNames ->
        [audit EXCEPT !.out=@-1,
           !.expected=IF audit.reject # None THEN audit.reject ELSE IF audit.accepted THEN None ELSE @,
           !.reject=None, !.accepted=FALSE,
           !.total=IF n="Success" THEN 0 ELSE @,
           !.starts=IF n="Success" THEN <<>>
                     ELSE IF n \in {"Withdrawal","Void"} /\ ~Live THEN SubSeq(@,1,Len(@)-1) ELSE @,
           !.owed=IF n="Success" THEN @ \cup Waiting ELSE @]
 [] n \in {"Forward","ResendUpstream"} ->
        [audit EXCEPT !.seen=IF Live THEN {} ELSE @ \cup {d[2]},
                       !.owed=@ \ {d[1]}]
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
 [] n \in (Proofs \cup {"AS","Copy"}) /\ (~audit.client \/ Mode="cache" \/
           (Usable /\ t<g.replace /\ ~g.doubted /\ ~(a.asked /\ ~a.newTgt))) -> "S5 login"
 [] n \in {"Renew","TGS"} /\ d[2] \in audit.retired -> "S6 retired"
 [] n="Renew" /\ d[2] \in audit.renew -> "S6 renewal"
 [] n="Success" /\ ~audit.service -> "S7 no grant"
 [] y.count # expectedCount -> "S7 count"
 [] n="Refuse" /\ r[d[1]].state="absent" /\ ~Open /\ ~(Stopped /\ ~Usable)
      -> "R1 missing admission"
 [] n \in StartNames /\ Mode="typed" /\ Stopped /\ ~Usable -> "R1 typed stop"
 [] n \in StartNames /\ Open -> "R1 stale admission"
 [] \E j \in 1..Len(b.starts) :
       Len(b.starts)-j+1 > N + ((y.now-b.starts[j]) \div C) -> "S8 rate"
 [] (y.a.active /\ y.now-y.a.since>L) \/
     (\E i \in Ids : y.r[i].state="in" /\ y.now-y.r[i].since>W) -> "S9 deadline"
 [] n \in {"Void","Withdrawal","Cancel"} /\ audit.wire -> "S10 sent void"
 [] n \in {"Forward","Refuse","RefuseW"} /\ r[d[1]].state \in {"forwarded","refused"}
      -> "S11 duplicate decision"
 [] \E i \in Ids : y.r[i].finals>1 \/
         (y.r[i].state="refused" /\ y.r[i].sent>0) -> "S11 refusal or duplicate"
 [] n \in {"Forward","ResendUpstream"} /\ d[2]= <<>> -> "S11 no token"
 [] n \in {"Forward","ResendUpstream"} /\ d[2] \in audit.seen -> "S12 replay"
 [] n#"EndpointClose" /\ (\E i \in Ids : x.tunnel[i] /\ ~y.tunnel[i]) -> "S13 tunnel"
 [] n \in {"Readmit","Rejoin","Refuse"} /\ d[1] \in audit.owed -> "R2 lost success"
 [] n="Read" /\ d[1]="service" /\ a.step="foreign" /\ g.id#0 /\
       x.viaHome /\ ~y.tgt.served -> "R7 referral"
 [] n="Read" /\ Mode#"cache" /\ d[1] \in {"20","31","32","44"} /\
       ~g.served /\ ~y.a.fatal -> "R7 unserved"
 [] g.id#0 /\ g.doubted /\ ~y.tgt.doubted /\ y.tgt.id=g.id /\
       n \notin {"AS","Proof"} -> "R7 lost doubt"
 [] a.fatal /\ n \in Packets -> "R7 continued"
 [] n \in {"TGS","Renew"} /\ g.doubted /\ a.had /\ a.value#x.marked /\
       a.value \in Values /\ a.proof="none" -> "R7 skipped recovery"
 [] (IF y.openUntil>y.now THEN y.openUntil-y.now ELSE 0) # left -> "R9 cooldown"
 [] n="Refuse" /\ Held /\ r[d[1]].state="absent" -> "R10 held refusal"
 [] n \in {"Refuse","RefuseW"} /\ (d[2].status \notin 500..599 \/ d[2].challenge)
      -> "R12 challenge"
 [] n \in {"Refuse","RefuseW"} /\ (d[2].kind \notin {"configuration","internal","local"}
       \/ (d[2].kind="local" /\ d[2].connected)) -> "R13 false cause"
 [] n \in {"Refuse","RefuseW"} /\ d[2].retry # -1 /\
         d[2].retry \notin (IF Open THEN {x.openUntil-t} ELSE 1..C) -> "R13 retry"
 [] n \in {"Refuse","RefuseW"} /\ d[2].leak -> "R14 leak"
 [] OTHER -> "ok"

Safe == violation="ok"
Allowed(n) == /\ Menu={} \/ n \in Menu
              /\ Len(Plan)=0 \/ (x.pc<Len(Plan) /\ n \in Plan[x.pc+1])
Do(n,d,y) ==
 /\ Allowed(n)
 /\ event'=n /\ detail'=IF Live THEN <<>> ELSE d
 /\ x' = IF Len(Plan)=0 THEN y ELSE [y EXCEPT !.pc=@+1]
 /\ audit'=Observe(n,d,y)
 /\ violation'=Check(n,d,y,audit')

(***************************************************************************
 One visible arrival and its hidden case decision share a transition (1).
 Rejudgements use the same decision without a second arrival.
 ***************************************************************************)
Member(i) == [r[i] EXCEPT !.state="in",
               !.since=IF r[i].state="absent" THEN t ELSE @,
               !.again=IF r[i].state="retry" THEN Min(2,@+1) ELSE @]
Start(i) == [Empty EXCEPT !.active=TRUE, !.since=t, !.starter=i,
                 !.healthyStart=Healthy /\ x.configured#x.marked, !.refresh=i=0, !.had=i#0, !.value=x.configured]
Admit(i) ==  \* 1 hidden admission, probe or readmission
 LET name == IF r[i].state="retry" THEN "Readmit" ELSE IF x.count=N THEN "Probe" ELSE "Admission"
 IN Do(name,<<i>>,[x EXCEPT !.a=Start(i), !.r[i]=Member(i),
       !.tgt=IF Mode="cache" THEN (IF x.cache THEN NewTgt(t,1) ELSE NoTgt) ELSE @])
Join(i) == \* 1 hidden join
 Do(IF r[i].state="retry" THEN "Rejoin" ELSE "Join",<<i>>,
    [x EXCEPT !.r[i]=Member(i), !.a.had=TRUE])
Refresh == \* 1,6 hidden
 /\ ~a.active /\ ~Open /\ Usable /\ g.replace<=t /\ ~g.refreshed /\ Mode#"cache"
 /\ Do("Refresh",<<>>,[x EXCEPT !.a=Start(0)])

\* 2,10,11 visible upstream socket. A fresh pair even for retransmission.
Forward(i,repeat) ==
 LET pair == IF Fault \in {"reuse","coarse"} THEN <<t,0>> ELSE <<t,x.auth+1>>
 IN Do(IF repeat THEN "ResendUpstream" ELSE "Forward",<<i,pair>>,
       [x EXCEPT !.r[i].state="forwarded", !.r[i].sent=Min(2,@+1),
          !.auth=IF Live THEN 0 ELSE @+1])
\* 2,12-14 visible client socket. Silent is an abstract KDC observation.
Refuse(i,deadline) ==
 /\ Allowed(IF deadline THEN "RefuseW" ELSE "Refuse")
 /\ LET local == r[i].local
        stopped == ~Usable /\ (Stopped \/ r[i].rejected)
        denied == Open /\ r[i].state \in {"absent","retry"}
        choices == IF stopped \/ (~denied /\ local) THEN {500,503}
                ELSE IF ~denied /\ r[i].silent THEN {503,504} ELSE {503}
        types == IF stopped THEN {"configuration"}
              ELSE IF ~denied /\ local THEN {"configuration","internal"}
              ELSE {"internal","local"}
        compact == Live \/ "Compact" \in Menu
     IN \E status \in (IF compact THEN {503} ELSE choices),
           kind \in (IF compact THEN {IF stopped THEN "configuration" ELSE "internal"} ELSE types),
           connected \in (IF compact THEN {FALSE} ELSE BOOLEAN),
           retry \in (IF compact THEN {-1} ELSE ({-1} \cup (IF Open THEN {x.openUntil-t} ELSE 1..C))) :
         /\ ~(connected /\ kind="local")
         /\ LET reply == [status |-> IF Fault="407" /\ Open /\ r[i].state="absent" THEN 407 ELSE status,
                           challenge |-> Fault="challenge" \/ (Fault="407" /\ Open /\ r[i].state="absent"), connected |-> connected,
                           kind |-> IF Fault="blame" THEN "connection_timeout" ELSE kind,
                           retry |-> IF Fault="zero" /\ Open THEN 0 ELSE retry,
                           leak |-> Fault="identity"]
            IN Do(IF deadline THEN "RefuseW" ELSE "Refuse",<<i,reply>>,
                 [x EXCEPT !.r[i].state="refused", !.r[i].finals=@+1,
                           !.r[i].sent=IF Fault="407" /\ Open /\ r[i].state="absent" THEN 1 ELSE @])
Judge(i) == \* 1,2 hidden
 IF Fault="refuseAll" THEN Refuse(i,FALSE)
 ELSE IF a.active THEN Join(i)
 ELSE IF (Stopped /\ ~Usable /\ Fault#"repeat" /\ Fault#"typedStop") \/ (Open /\ Fault#"stale") THEN Refuse(i,FALSE)
 ELSE Admit(i)
Arrive == \* 1,10 visible client socket
 \E i \in Ids : /\ r[i].state="absent"
                 /\ IF Held /\ Fault#"held" THEN Forward(i,FALSE) ELSE Judge(i)
Direct == \* 10 visible client and direct target, bypasses upstream
 \E i \in Ids : /\ r[i].state="absent"
                 /\ Do("Direct",<<i>>,[x EXCEPT !.r[i].state="direct"])
Settle == \* 2 hidden choice and rejudgement, visible output as above
 \E i \in Pending :
    CASE r[i].state="ok" -> Forward(i,FALSE)
      [] r[i].state="bad" -> Refuse(i,FALSE)
      [] OTHER -> Judge(i) \/ Refuse(i,FALSE)
AtW == \* 2 visible client socket
 \E i \in Due : Refuse(i,TRUE)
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
      /\ \/ /\ r[i].sent=1 /\ Forward(i,TRUE)
         \/ Do("Complete",<<i>>,[x EXCEPT !.r[i].finals=1]) \* 10 visible client
   \/ /\ Live /\ r[i].state \in {"refused","forwarded","gone"}
      /\ Do("Recycle",<<i>>,[x EXCEPT !.r[i]=Absent]) \* hidden fresh identity

(***************************************************************************
 KDC socket. One outstanding exchange. Destinations share the proof identity.
 The first answer read wins. A lost response leaves the exchange outstanding.
 ***************************************************************************)
Ready == a.active /\ ~a.grant /\ ~a.fatal /\ a.answer=None
Login == /\ Mode#"cache" /\ (a.had \/ Fault \in {"background","idleAS"})
         /\ (~Usable \/ t>=g.replace \/ g.doubted \/ (a.asked /\ ~a.newTgt))
         /\ ~Barred(a.value)
Send(n,k,v,step) ==
 Do(n,<<k,v>>,[x EXCEPT !.a.sent=TRUE, !.a.step=step, !.a.dest={k},
     !.a.value=IF n="Proof" THEN v ELSE @,
     !.a.proof=CASE n="Proof" -> "pending"
                 [] n="PrimaryProof" -> "primary"
                 [] OTHER -> @,
     !.a.asked=IF n \in {"AS","Proof"} THEN TRUE ELSE @,
     !.tgt.doubted=IF n \in {"AS","Proof"} \/ Fault="clearOnReuse" THEN FALSE ELSE @,
     !.tgt.renewed=IF n="Renew" THEN TRUE ELSE @])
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
 /\ Ready /\ Login /\ a.step="idle" /\ a.proof="replica"
 /\ Send("PrimaryProof","primary",a.value,"proof")
Copy == \* 3,4 visible KDC
 /\ Ready /\ a.step="proof"
 /\ \E k \in (IF a.proof="primary" THEN {"primary"} ELSE Kdcs) :
       Do("Copy",<<k,a.value>>,[x EXCEPT !.a.dest=@ \cup {k}])
Resend == \* 3,6 visible KDC, same logical presentation
 /\ Ready /\ a.step \in {"as","renew","tgs","foreign"}
 /\ \E k \in Kdcs : Do("Resend",<<k,a.step>>,[x EXCEPT !.a.dest=@ \cup {k}])
CanUse == /\ Ready /\ a.step="idle" /\ Usable
          /\ (~g.doubted \/ ~a.had \/ a.proof#"none" \/
              a.value=x.marked \/ a.value \notin Values \/ Fault="ignore31")
TGS == \* 6,7 visible KDC
 /\ CanUse /\ \E k \in Kdcs : Send("TGS",k,g.id,"tgs")
Renew == \* 6 visible KDC
 /\ CanUse /\ t>=g.replace /\ (~g.renewed \/ Fault="renewAgain") /\ Mode#"cache"
 /\ \E k \in Kdcs : Send("Renew",k,g.id,"renew")
ForeignTGS == \* 7 visible KDC. Optional referral ticket, one other realm.
 /\ Ready /\ a.step="idle" /\ x.foreign>t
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
 [] OTHER -> "OtherError"
Answer == \* 3-8 visible KDC socket
 /\ Ready /\ a.step#"idle"
 /\ \E k \in a.dest, code \in (IF Healthy THEN ReplySet \cap {"25","accept","service","renewed"}
                              ELSE ReplySet \cup {"error","52"}) :
      Do(ReplyName(code),<<code,k>>,[x EXCEPT !.a.answer=code, !.a.from=k])
Lost == \* 3,5 lab only, invisible to proxy
 /\ Ready /\ a.step="proof" /\ ~Healthy
 /\ \E k \in a.dest, code \in {"24","accept"} : Do("Lost",<<code,k>>,[x EXCEPT !.a.dest=@ \ {k}])
Silence == \* 3 KDC absence. Tick needs no reply.
 /\ Ready /\ a.step#"idle" /\ ~Healthy /\ Do("Silence",<<>>,x)
Late == \* 3 visible KDC, hidden discard
 /\ x.late /\ Do("Late",<<>>,[x EXCEPT !.late=FALSE])
ReadResult(code) ==
 LET base == [x EXCEPT !.a.answer=None, !.a.from=None, !.a.dest={}, !.a.step="idle"]
     fresh == IF Live THEN 1 ELSE x.seq+1
 IN CASE code \in {"accept","renewed","grantAS"} ->
      [base EXCEPT !.tgt=NewTgt(t,fresh), !.viaHome=FALSE, !.seq=fresh, !.a.newTgt=TRUE,
        !.a.proof=IF code="accept" THEN "accepted" ELSE @,
        !.a.rejected=IF code="accept" THEN FALSE ELSE @,
        !.marked=IF code="accept" /\ Fault="liftOnRead" THEN None ELSE @,
        !.count=IF Fault="tgtReset" THEN 0 ELSE @]
 [] code="24" ->
      [base EXCEPT !.a.rejected=TRUE, !.marked=IF Fault="setOnRead" THEN a.value ELSE @,
        !.a.proof=IF a.proof="primary" THEN "primaryRejected"
                 ELSE IF a.from="other" THEN "replica" ELSE "rejected"]
 [] code="referral" -> [base EXCEPT !.foreign=t+6, !.viaHome=g.id#0]
 [] code="service" -> [base EXCEPT !.a.grant=TRUE,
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
 [] OTHER -> [base EXCEPT !.a.proof=IF a.step="proof" THEN "other" ELSE @]
Read == \* 3-8 hidden read, retirement and grant
 /\ a.answer#None /\ ~Expired
 /\ \/ Do("Read",<<a.answer,a.from>>,ReadResult(a.answer))
    \/ /\ a.answer="referral"
       /\ Do("Read",<<a.answer,a.from>>,[ReadResult(a.answer) EXCEPT !.foreign=0])

(***************************************************************************
 Ends. Membership is frozen until all the resulting decisions are made.
 ***************************************************************************)
Disposition(i,n) ==
 IF i \notin Waiting THEN r[i] ELSE
 [r[i] EXCEPT !.rejected=a.rejected, !.local=n="Void", !.silent=n="Timeout" /\ a.sent, !.state =
    CASE n="Success" /\ Fault="dropGrant" -> "gone"
      [] n="Success" -> IF Fault="serial" /\ i#a.starter THEN "retry" ELSE "ok"
      [] n \in {"Failure","Timeout"} /\ i#a.starter -> "retry"
      [] OTHER -> "bad"]
Finish(n) ==
 LET failure == n \in {"Failure","Timeout"}
     trip == failure /\ NextCount >= (IF Fault="early" THEN N-1 ELSE N) /\ Fault#"never"
     stop == IF Fault="configured" THEN x.configured ELSE a.value
 IN Do(n,<<>>,[x EXCEPT
      !.r=[i \in Ids |-> Disposition(i,n)],
      !.count=IF failure \/ (Fault="wrongRow" /\ a.rejected) THEN NextCount ELSE IF n="Success" THEN 0 ELSE @,
      !.openUntil=IF trip THEN t+C ELSE @,
      !.marked=CASE a.rejected -> IF Fault="successUnmarks" /\ n="Success" THEN @ ELSE stop
                   [] a.proof="accepted" -> None
                   [] OTHER -> @,
      !.tgt.doubted=IF Fault="forgetDoubt" THEN FALSE ELSE @,
      !.ticket=IF n="Success" /\ Holds THEN t+2*Life ELSE @,
      !.tgt.refreshed=IF n="Success" /\ a.refresh /\ ~a.newTgt THEN TRUE ELSE @,
      !.tunnel=IF trip /\ Fault="tunnel" THEN [i \in Ids |-> FALSE] ELSE @,
      !.late=@ \/ (a.step#"idle"), !.a=Empty])
Success == a.grant /\ Finish("Success") \* 2,8 hidden
Failure == \* 3,7,8 hidden. Discovery, final error or giving up early.
 /\ a.active /\ ~a.grant /\ (Mode#"fast") /\ Finish("Failure")
Void == \* 3,8 hidden known local or opaque cause
 /\ a.active /\ ~a.sent /\ ~Healthy /\ Finish("Void")
Withdrawal == \* 3 hidden
 /\ a.active /\ ~a.sent /\ Waiting={} /\ Finish("Withdrawal")
Timeout == \* 3 hidden
 /\ Expired /\ ((~a.sent /\ Finish("Void")) \/ Finish("Timeout"))

\* 3,5,9,10 lab and clocks. Cyclic runs translate timestamps by two
\* at every second tick. Only differences survive, including past origins.
Shift(z,delta) == IF z<=t+1 THEN 0 ELSE z-delta
Pass(delta) ==
 [x EXCEPT !.now=t+1-delta, !.openUntil=Shift(@,delta),
    !.ticket=Shift(@,delta), !.foreign=Shift(@,delta),
    !.tgt=IF g.expiry<=t+1 THEN NoTgt
          ELSE [g EXCEPT !.expiry=@-delta, !.replace=Shift(@,delta)],
    !.a.since=IF a.active THEN @-delta ELSE 0,
    !.r=[i \in Ids |-> [r[i] EXCEPT !.since=IF i \in Waiting THEN @-delta ELSE 0]]]
Tick ==
 /\ Live \/ t<Horizon
 /\ ~(Mode="fast" /\ a.active)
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
           !.marked=IF Fault="editClears" THEN None ELSE @])
Kinit == \* 7,9 lab only
 /\ Mode="cache" /\ \E present \in BOOLEAN : Do("Kinit",<<present>>,[x EXCEPT !.cache=present])
EarlyEnd == \* 6,10 hidden stop using a ticket at most one sixth early
 \/ /\ Usable /\ t>=g.replace /\ a.step \notin {"renew","tgs"}
    /\ Do("EarlyTGT",<<>>,[x EXCEPT !.tgt=NoTgt])
 \/ /\ Held /\ x.ticket-t<=Life \div 3 /\ Do("EarlyTicket",<<>>,[x EXCEPT !.ticket=0])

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

Ordinary == Arrive \/ Direct \/ Refresh \/ Client \/ SendNext \/ Copy \/ Resend
            \/ Answer \/ Lost \/ Silence \/ Late \/ Read \/ Failure \/ Void
            \/ Withdrawal \/ Tick \/ Sleep \/ ClockStep \/ File \/ Kinit
            \/ EarlyEnd \/ Mutants
\* 1-4,7. Urgent steps block time. Same-instant arrivals may join before an end.
Next ==
 IF Pending#{} THEN Settle \/ Arrive
 ELSE IF Due#{} THEN AtW
 ELSE IF Expired THEN IF Fault="hang" /\ x.count=N THEN Tick ELSE (Timeout \/ Arrive)
 ELSE IF a.grant THEN Success \/ Arrive
 ELSE IF a.fatal THEN Finish("Failure") \/ BadReplace \/ Arrive
 ELSE IF MustStop THEN Finish(IF a.sent THEN "Failure" ELSE "Void") \/ Arrive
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
Timely == a.healthyStart /\ event="Read" /\ audit.service /\ ~Expired /\ (Waiting \ Due)#{}
Forwarded == \E i \in Ids : r[i].state="forwarded"
Conditions == []Good /\ <>Timely
P4 == (TimeMoves /\ Demand) => [](Conditions => <>Forwarded)
P5 == (TimeMoves /\ Demand) => []((x.corrected /\ Conditions) => <>Forwarded)
\* Negated premises. A temporal counterexample is a productive lasso.
Reach1 == ~(TimeMoves /\ <>a.active)
Reach2 == ~(TimeMoves /\ <>(Waiting#{}))
Reach3 == ~(TimeMoves /\ <>Open)
Reach4 == ~(TimeMoves /\ Demand /\ <>Conditions)
Reach5 == ~(TimeMoves /\ Demand /\ <>(x.corrected /\ Conditions))
\* Same controls as round one, now redundant under divergent time.
P1Drain == P1
P2Drain == P2
P3Drain == P3
=============================================================================
