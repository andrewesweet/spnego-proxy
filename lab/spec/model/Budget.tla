------------------------------- MODULE Budget -------------------------------
\* One tick is 30 s. The proxy limits proofs the KDC has not accepted. The
\* directory charges any such proof once, or never, at any time from its sending
\* until Late ticks after the attempt ended. Values, edits and rejections need
\* no variable: the limit ignores them, so every order of them is allowed.
EXTENDS Naturals
\* BREAKER-15 in rules/breaker.md. Breaker.tla has the same count beside the breaker
\* and the mark, but not the directory. B is M there, and Pause is Z.
CONSTANTS B,      \* budget of one series
          Pause,  \* ticks from the last end to a new series
          L,      \* longest attempt
          Late,   \* longest delay of a charge after the end
          Reset,  \* the directory forgets after more than this many quiet ticks
          Others, \* TRUE: other clients also fail
          Refund, \* what an accepted copy takes off the count: "one", or the
                  \* planted faults "group" (all copies of this attempt) and "all"
          EndClock \* FALSE: the pause runs from the sending, which L makes safe too
VARIABLES s, mine, quiet, run, age, open, pend, d, calm, clean
vars == <<s, mine, quiet, run, age, open, pend, d, calm, clean>>
Min(a,b) == IF a<b THEN a ELSE b
Cap == 9
Init == /\ s=0 /\ mine=0 /\ quiet=Pause /\ run=FALSE /\ age=0 /\ open=0
        /\ pend=[i \in 0..Late |-> 0] /\ d=0 /\ calm=Reset+1 /\ clean=TRUE
Spent == s>=B /\ quiet<Pause
Fresh == IF quiet>=Pause THEN 0 ELSE s
Admit == /\ ~run /\ ~Spent /\ run'=TRUE /\ age=0 /\ s'=Fresh /\ mine'=0
         /\ UNCHANGED <<quiet,age,open,pend,d,calm,clean>>
\* A first proof, a copy or the proof to the primary: each sending counts.
Send == /\ run /\ s<B /\ s'=s+1 /\ mine'=mine+1 /\ open'=Min(open+1,Cap)
        /\ quiet'=IF EndClock THEN quiet ELSE 0
        /\ UNCHANGED <<run,age,pend,d,calm,clean>>
\* The accepted copy is never charged. Others of the same proof may have been, by
\* a KDC that lags behind.
Accepted == /\ run /\ open>0 /\ open'=open-1
            /\ s'=CASE Refund="one" -> s-1 [] Refund="group" -> s-mine [] OTHER -> 0
            /\ mine'=IF Refund="one" THEN mine-1 ELSE 0
            /\ UNCHANGED <<quiet,run,age,pend,d,calm,clean>>
End == /\ run /\ run'=FALSE /\ age'=0 /\ open'=0
       /\ pend'=[pend EXCEPT ![Late]=Min(@+open,Cap)]
       /\ quiet'=IF EndClock /\ mine>0 THEN 0 ELSE quiet
       /\ UNCHANGED <<s,mine,d,calm,clean>>
Charge == /\ d'=Min(IF calm>Reset THEN 1 ELSE d+1, Cap) /\ calm'=0
          /\ UNCHANGED <<s,mine,quiet,run,age,clean>>
Land == \/ /\ open>0 /\ open'=open-1 /\ pend'=pend /\ Charge
        \/ \E i \in 0..Late : pend[i]>0 /\ pend'=[pend EXCEPT ![i]=@-1] /\ open'=open /\ Charge
Drop == \/ /\ open>0 /\ open'=open-1 /\ UNCHANGED <<s,mine,quiet,run,age,pend,d,calm,clean>>
        \/ \E i \in 0..Late : pend[i]>0 /\ pend'=[pend EXCEPT ![i]=@-1]
                               /\ UNCHANGED <<s,mine,quiet,run,age,open,d,calm,clean>>
Other == /\ Others /\ clean /\ clean'=FALSE /\ d'=Min(IF calm>Reset THEN 1 ELSE d+1, Cap) /\ calm'=0
         /\ UNCHANGED <<s,mine,quiet,run,age,open,pend>>
Tick == /\ ~(run /\ age=L) /\ pend[0]=0
        /\ pend'=[i \in 0..Late |-> IF i=Late THEN 0 ELSE pend[i+1]]
        /\ quiet'=Min(quiet+1,Pause) /\ calm'=Min(calm+1,Reset+1)
        /\ age'=IF run THEN age+1 ELSE 0
        /\ UNCHANGED <<s,mine,run,open,d,clean>>
Next == Admit \/ Send \/ Accepted \/ End \/ Land \/ Drop \/ Other \/ Tick
Spec == Init /\ [][Next]_vars
AtMostB == d<=B
NotB == d<B
AtMost9 == d<=8
=============================================================================
