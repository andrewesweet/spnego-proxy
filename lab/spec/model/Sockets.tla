---- MODULE Sockets ----
EXTENDS Tunnel
CONSTANT Recording
Limit == 16
Obs == CASE Recording="trace-legal" -> <<"CONNECT.good", "Sendup", "Accept", "SeeAsk", "Send.200", "See200", "Arriveup", "Endup", "ArriveEndup", "Senddown", "Arrivedown", "Enddown", "ArriveEnddown">>
         [] Recording="trace-early" -> <<"CONNECT.good", "Sendup", "Accept", "SeeAsk", "Arriveup", "Send.200", "See200">>
         [] Recording="trace-firstFin" -> <<"CONNECT.good", "Sendup", "Accept", "SeeAsk", "Send.200", "See200", "Arriveup", "Endup", "ArriveEndup", "ArriveEnddown">>
VARIABLE idx, gap, askSeen, headSeen
rv == <<v,idx,gap,askSeen,headSeen>>
ReplayInit == Init /\ idx=0 /\ gap=0 /\ askSeen=FALSE /\ headSeen=FALSE
Match(a) == /\ idx<Len(Obs) /\ Obs[idx+1]=a /\ idx'=idx+1 /\ gap'=0
Hidden == {"Serve","Admit","Contact","Ask.a","Read.200","Commit","PassHead",
           "Receiveup","Receivedown","ReadEndup","ReadEnddown","Passup","Passdown",
           "PassEndup","PassEnddown","Close"}
SocketStep ==
 /\ Next /\ UNCHANGED <<askSeen,headSeen>>
 /\ (last'="Send.200" => askSeen)
 /\ (last' \in {"Arrivedown","ArriveEnddown"} => headSeen)
 /\ IF last' \in Hidden THEN /\ gap<Limit /\ gap'=gap+1 /\ UNCHANGED idx
                          ELSE Match(last')
Observe ==
 /\ UNCHANGED v
 /\ \/ (/\ x[1].asks=1 /\ ~askSeen /\ Match("SeeAsk")
         /\ askSeen'=TRUE /\ UNCHANGED headSeen)
    \/ (/\ x[1].head="passed" /\ x[1].code=200 /\ ~headSeen /\ Match("See200")
         /\ headSeen'=TRUE /\ UNCHANGED askSeen)
Replay == ReplayInit /\ [][SocketStep \/ Observe]_rv
NoMatch == idx<Len(Obs)
====
