-------------------------- MODULE Credentials --------------------------
EXTENDS Naturals, Sequences, FiniteSets
CONSTANT Fault
VARIABLES tick, source, seen, failed, held, wall, issued, until
vars == <<tick, source, seen, failed, held, wall, issued, until>>

\* BREAKER-7, 8, 9. At elapsed time zero a service grant is unusable.
\* The threshold is one and C is two ticks. The platform can replace
\* its cache at any time during cooldown. The next grant is usable.
\* Model only the result at the library boundary. There are no key bytes.
BeforeGrant == 3
Init == /\ tick = BeforeGrant /\ source = 1 /\ seen = 1 /\ failed=0
        /\ held=0 /\ until=0 /\ wall=1 /\ issued = <<>>

Unusable ==
        /\ tick=BeforeGrant /\ tick'=0 /\ UNCHANGED <<source,seen,wall,issued>>
        /\ failed' = IF Fault="skipFailure" THEN 0 ELSE 1
        /\ held' = IF Fault="keepUnusable" THEN 1 ELSE 0
        /\ until' = 2

Replace == /\ source=1 /\ tick<2
           /\ source'=2
           /\ until'=IF Fault="reopen" THEN tick ELSE until
           /\ UNCHANGED <<tick, seen, failed, held, wall, issued>>

Advance == /\ tick<2 /\ tick'=tick+1
           /\ UNCHANGED <<source, seen, failed, held, wall, issued, until>>

Fetch == /\ tick>=until /\ failed=1 /\ held=0
         /\ seen'=IF Fault="staleCache" THEN seen ELSE source
         /\ held'=IF Fault="noRetry" THEN 0 ELSE 2
         /\ failed'=0
         /\ UNCHANGED <<tick, source, wall, issued, until>>

\* BREAKER-11. A second client has a working ticket. Issue once at
\* second 1, once at 1001 and twice at second 1 after correction.
\* Only the seconds field follows wall time. Microseconds need only
\* distinguish tokens in that second. Neither step advances tick.
Issue == LET i == Len(issued)+1
             seconds == IF Fault="highWater" /\ i>2 THEN 1001 ELSE wall
             usec == IF Fault="reuse" THEN 0 ELSE i
         IN /\ i<=4 /\ issued'=Append(issued,<<seconds,usec>>)
            /\ wall'=IF i=1 THEN 1001 ELSE 1
            /\ until'=IF Fault="wallTimer" /\ i=1 THEN 0 ELSE until
            /\ UNCHANGED <<tick,source,seen,failed,held>>

Spec == Init /\ [][Unusable \/ (tick#BeforeGrant /\ (Replace \/ Advance \/ Fetch \/ Issue))]_vars
Cooldown == tick=BeforeGrant \/ until=2
Service == tick=BeforeGrant \/ (held#1 /\ ((failed=0) = (held=2)) /\ (tick<2 => failed=1))
Cache == held=2 => seen=source
Current == \A i \in DOMAIN issued : issued[i][1]=(IF i=2 THEN 1001 ELSE 1)
Distinct == Cardinality({issued[i] : i \in DOMAIN issued})=Len(issued)
Miss == ~(held=2 /\ source=2 /\ Len(issued)=4)
========================================================================
