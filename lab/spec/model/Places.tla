------------------------------- MODULE Places -------------------------------
\* TUNNEL-19: the clients above K. Tunnel.tla has the clients that are served. Here
\* their exchanges are one state, and what counts is who gets a place, a 503 or
\* nothing, and when. One tick is a second or more.
EXTENDS Naturals, FiniteSets, TLC
CONSTANTS C,     \* clients
          K, Q,  \* places, and connections that are taken without one
          W, F,  \* the wait for a place, the final drain after the 503
          Fault
\* at: out, queue (the listen queue of the system), waiting, served, turned, gone.
\* age: ticks in this state. taken: ticks since the proxy took the connection without a
\* place. spoke: the client has sent something. left: it has ended its sending.
\* cut: it has aborted. told: it got the 503. early, asked, shut: marks of a breach.
VARIABLES c, stop
vars == <<c,stop>>
Same == Permutations(C) \* for the checks without a promise about the end
New == [at |-> "out", age |-> 0, taken |-> 0, spoke |-> FALSE, left |-> FALSE,
        cut |-> FALSE, told |-> FALSE, early |-> FALSE, asked |-> FALSE, shut |-> FALSE]
Init == c=[i \in C |-> New] /\ stop=FALSE
In(s) == {i \in C : c[i].at \in s}
Bad(f) == Fault=f
Place == Cardinality(In({"served"}))<K
Above == In({"waiting"} \cup (IF Bad("drainFree") THEN {} ELSE {"turned"}))
Room == Cardinality(Above)<Q \/ Bad("noSmallLimit")
Set(i,z) == c'=[c EXCEPT ![i]=z] /\ UNCHANGED stop
\* What no longer counts is cleared, so that equal states are equal.
Go(i,s) ==
 CASE s="gone" -> [New EXCEPT !.at=s, !.told=c[i].told]
   [] s="served" -> [New EXCEPT !.at=s, !.taken=c[i].taken]
   [] OTHER -> [c[i] EXCEPT !.at=s, !.age=0]

\* The clients. None of these steps is owed to anybody.
Connect(i) == c[i].at="out" /\ Set(i,Go(i,"queue"))
Speak(i) == c[i].at \in {"queue","waiting"} /\ ~c[i].spoke /\ ~c[i].left /\ Set(i,[c[i] EXCEPT !.spoke=TRUE])
Leave(i) == c[i].at \in {"queue","waiting","turned"} /\ ~c[i].left /\ Set(i,[c[i] EXCEPT !.left=TRUE])
Abort(i) == c[i].at \in {"queue","waiting","turned"} /\ ~c[i].cut /\ Set(i,[c[i] EXCEPT !.cut=TRUE])
End(i) == c[i].at="served" /\ Set(i,Go(i,"gone"))
Signal == ~stop /\ stop'=TRUE /\ UNCHANGED c

\* The proxy. A free place goes to a client that waits, else to the listen queue.
Serve(i) ==
 /\ Place \/ Bad("overK")
 /\ ~stop \/ Bad("lateServe")
 /\ \/ c[i].at="waiting" /\ ~c[i].cut
    \/ c[i].at="queue" /\ In({"waiting"})={}
 /\ Set(i,Go(i,"served"))
Take(i) ==
 /\ c[i].at="queue" /\ ~stop /\ ~Place /\ Room
 /\ Set(i,Go(i,"waiting"))
\* The 503 and the proxy's own end are one step. The answer fits into an empty buffer.
TurnAway(i) ==
 /\ c[i].at="waiting" /\ ~c[i].cut
 /\ \/ stop
    \/ c[i].age=W /\ ~Place /\ (Bad("silentHold") => c[i].spoke)
    \/ Bad("atOnce") /\ ~Place
    \/ Bad("noLook") /\ c[i].age=W
 /\ ~Bad("forever")
 /\ Set(i,[Go(i,"turned") EXCEPT !.told=TRUE, !.early=~stop /\ (c[i].age<W \/ Place)])
LetGo(i) ==
 /\ \/ c[i].at="turned" /\ (c[i].left \/ c[i].cut \/ (c[i].age=F /\ ~Bad("holdDrain")))
    \/ c[i].at="waiting" /\ (stop \/ c[i].cut)
    \/ c[i].at="queue" /\ (stop \/ (Bad("drop") /\ ~Place /\ ~Room))
 /\ Set(i,[Go(i,"gone") EXCEPT !.shut=~stop /\ ~c[i].told /\ ~c[i].cut])
Contact(i) == Bad("contact") /\ c[i].at="waiting" /\ c[i].spoke /\ ~c[i].asked /\ Set(i,[c[i] EXCEPT !.asked=TRUE])
Proxy(i) == Serve(i) \/ Take(i) \/ TurnAway(i) \/ LetGo(i) \/ Contact(i)

\* "At once": time does not pass while the proxy owes a step.
Owes ==
 \/ Bad("holdDrain")=FALSE /\ \E i \in C : c[i].at="turned" /\ (c[i].left \/ c[i].cut \/ c[i].age=F)
 \/ \E i \in C : c[i].at="waiting" /\ (stop \/ c[i].cut)
 \/ ~Bad("forever") /\ \E i \in C : c[i].at="waiting" /\ c[i].age=W /\ (Bad("silentHold") => c[i].spoke)
 \/ ~stop /\ Place /\ ~Bad("ignore") /\ In({"waiting","queue"})#{}
 \/ ~stop /\ ~Place /\ Room /\ In({"queue"})#{}
 \/ stop /\ In({"queue"})#{}
Cap(n) == IF n<W+F+1 THEN n+1 ELSE n
Tick == /\ ~Owes /\ UNCHANGED stop
        /\ c'=[i \in C |-> IF c[i].at \in {"waiting","turned"}
                           THEN [c[i] EXCEPT !.age=Cap(@), !.taken=Cap(@)] ELSE c[i]]
Next == Tick \/ Signal \/ \E i \in C : Proxy(i) \/ Connect(i) \/ Speak(i) \/ Leave(i) \/ Abort(i) \/ End(i)
Spec == Init /\ [][Next]_vars /\ WF_vars(Tick) /\ \A i \in C : WF_vars(Proxy(i))

\* At most K are served, and at most Q more are taken.
Counts == Cardinality(In({"served"}))<=K /\ Cardinality(In({"waiting","turned"}))<=Q
\* No 503 before W has passed, or while a place is free.
NotEarly == \A i \in C : ~c[i].early
\* Nobody holds a connection without a place for longer than W + F, silent or not.
Short == \A i \in C : /\ (c[i].at="waiting" => c[i].age<=W)
                      /\ (c[i].at \in {"waiting","turned"} => c[i].taken<=W+F)
\* Without the signal nobody that is still there is closed without an answer, and a
\* client without a place causes no contact.
Answered == \A i \in C : ~c[i].shut
Quiet == \A i \in C : ~c[i].asked
\* After the signal nobody gets a place, and no place stays empty while time passes.
Stopped == [][\A i \in C : stop /\ c[i].at#"served" => c'[i].at#"served"]_vars
Filled == [][(\E i \in C : c'[i].taken>c[i].taken /\ c[i].at="waiting") => stop \/ ~Place]_vars
\* Every client that connects gets a place or the 503, or is gone. The others need not do
\* anything for it.
Turn == \A i \in C : c[i].at="queue" ~> (c[i].at \in {"served","gone"} \/ c[i].told)
Over == \A i \in C : c[i].told ~> c[i].at="gone"
\* Reached: a wait that ends with a place, a silent client with a 503, a client that had to
\* stay in the listen queue and still gets its 503, and a drain after the signal.
NoLatePlace == ~\E i \in C : c[i].at="served" /\ c[i].taken=W
NoSilent == ~\E i \in C : c[i].told /\ ~c[i].spoke /\ c[i].taken=W+F
NoThird == ~(Cardinality({i \in C : c[i].told})>Q /\ Cardinality(In({"served"}))=K)
NoStopDrain == ~(stop /\ \E i \in C : c[i].at="turned" /\ c[i].age=F)
=============================================================================
