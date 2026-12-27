------------------------------ MODULE Trace ------------------------------
EXTENDS Breaker
CONSTANT Record
VARIABLES pos, hidden, outbox
tv == <<vars,pos,hidden,outbox>>
TInit == Init /\ pos=1 /\ hidden=0 /\ outbox={}
\* The examples occupy one time cell. The fixture records identical times
\* for hand-off and delivery, with separate records even for a cached hit.
Consume(e) == /\ pos<=Len(Record) /\ Record[pos]=e
              /\ pos'=pos+1 /\ hidden'=0
Hide == /\ hidden<12 /\ pos'=pos /\ hidden'=hidden+1
Match ==
 LET n == event'
     d == detail'
     initial == n \in {"Admission","Probe","Join","Forward","Refuse"}
                /\ r[d[1]].state="absent"
     decision == n \in {"Forward","ResendUpstream","Refuse"}
     record == IF decision THEN <<n,d[1],IF n#"Refuse" THEN d[2] ELSE <<d[2].status,d[2].kind>> >>
                ELSE <<n,d>>
 IN /\ outbox'=IF decision THEN outbox \cup {record} ELSE outbox
    /\ CASE initial -> Consume(<<"Arrive",d[1],r[d[1]].method>>)
         [] decision \/ n \in EndNames \cup {"Read","Bar","Notice",
                                      "Refresh","Replace","EarlyTGT","EarlyTicket","Seek","Abandon"} -> Hide
         [] OTHER -> Consume(record)
Deliver == \E e \in outbox :
             /\ Consume(e) /\ outbox'=outbox \ {e} /\ UNCHANGED vars
TNext == (Next /\ Safe' /\ Match) \/ Deliver
TraceSpec == TInit /\ [][TNext]_tv
\* Finite prefixes. A reachable bad state is an accepting embedding.
Unmatched == pos<=Len(Record) \/ outbox#{}
=============================================================================
