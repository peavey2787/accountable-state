----------------------------- MODULE CloseVote -----------------------------
(***************************************************************************)
(* Closing an epoch without its silent participants                        *)
(* (crates/edge/src/live/pipeline/close.rs).                               *)
(*                                                                         *)
(* Every signer signs at most one batch set per epoch (signatures are      *)
(* permanent). From its own collection a node can only sign the full set   *)
(* (rank 0); a close of attempt a may choose another set (rank a + 1).     *)
(* Each attempt has a fixed, rotating coordinator.                         *)
(*                                                                         *)
(* A proposal for attempt a is answered by a node that has not promised a  *)
(* higher attempt: one that signed nothing promises never to sign from its *)
(* own collection and never to adopt a close below a; one that signed      *)
(* reports its set and rank. The coordinator (which answers itself) closes *)
(* once the answering nodes block every other set (the signers outside     *)
(* them are fewer than Min), with the highest-ranked reported set, or any  *)
(* set when nobody reported one, unless it has since answered a later     *)
(* proposal itself.                                                        *)
(*                                                                         *)
(* Nodes crash at any time (they simply stop acting); the promise and the  *)
(* signed set are durable, so a restart changes nothing here.              *)
(* Messages are delayed arbitrarily: an answer reaches the coordinator     *)
(* unchanged at any later time, and a close may be adopted at any time.    *)
(*                                                                         *)
(* Safety: no two different sets are ever both certified (Min signatures). *)
(* It rests on quorum intersection: with 2 * Min > N any two certificates  *)
(* share a signer, and a signer signs once. gv_core::Session therefore     *)
(* rejects a minority threshold; close_neg_minority shows the fork it      *)
(* would allow even with this vote. The vote itself is for liveness: it    *)
(* makes the close choose a set that the nodes which already signed can    *)
(* still certify, instead of a second set that no one else can join.       *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS
    N,               \* number of signers (nodes 1..N)
    Min,             \* signatures that certify a set (threshold policy)
    Subsets,         \* sets a close may choose besides the full set
    MaxAttempt       \* bounds the coordinator rotation

Node    == 1..N
Full    == "full"
Sets    == {Full} \cup Subsets
None    == "none"
Attempt == 0..MaxAttempt
Rank    == 0..(MaxAttempt + 1)
NoSig   == [set |-> None, rank |-> 0]
\* An answer: who, and what it reported (NoSig: a promise).
AnswerT == [node : Node, sig : [set : Sets \cup {None}, rank : Rank]]

\* The coordinators rotate through the signers.
Coord(a) == (a % N) + 1

ASSUME Full \notin Subsets /\ None \notin Sets

VARIABLES
    signed,     \* node -> [set, rank] it signed, or NoSig
    promised,   \* node -> 0 (none) or 1 + the highest attempt it answered
    answers,    \* attempt -> answers sent for it (in flight or received)
    closed      \* attempt -> the set its coordinator closed with, or None

vars == <<signed, promised, answers, closed>>

Init ==
    /\ signed = [n \in Node |-> NoSig]
    /\ promised = [n \in Node |-> 0]
    /\ answers = [a \in Attempt |-> {}]
    /\ closed = [a \in Attempt |-> None]

\* Collection completed: the node signs the full set.
SignOwn(n) ==
    /\ signed[n] = NoSig
    /\ promised[n] = 0
    /\ signed' = [signed EXCEPT ![n] = [set |-> Full, rank |-> 0]]
    /\ UNCHANGED <<promised, answers, closed>>

\* Answer the proposal of attempt a: a promise, or the signed set.
Answer(n, a) ==
    /\ promised[n] <= a + 1
    /\ promised' = [promised EXCEPT ![n] = a + 1]
    /\ answers' = [answers EXCEPT ![a] = @ \cup {[node |-> n, sig |-> signed[n]]}]
    /\ UNCHANGED <<signed, closed>>

Answered(a) == {x.node : x \in answers[a]}
Reports(a)  == {x.sig : x \in {y \in answers[a] : y.sig /= NoSig}}
Blocks(a)   == Cardinality(Node \ Answered(a)) < Min
Highest(a)  == {r \in Reports(a) : \A q \in Reports(a) : q.rank <= r.rank}

\* The coordinator closes attempt a with set s (it has answered its own proposal).
Close(a, s) ==
    LET c == Coord(a) IN
    /\ closed[a] = None
    /\ signed[c] = NoSig
    /\ promised[c] <= a + 1          \* it answered no later proposal
    /\ c \in Answered(a)
    /\ Blocks(a)
    /\ Reports(a) /= {} => \E r \in Highest(a) : r.set = s
    /\ closed' = [closed EXCEPT ![a] = s]
    /\ signed' = [signed EXCEPT ![c] = [set |-> s, rank |-> a + 1]]
    /\ UNCHANGED <<promised, answers>>

\* A node that signed nothing adopts a close no older than its promise.
Adopt(n, a) ==
    /\ signed[n] = NoSig
    /\ closed[a] /= None
    /\ promised[n] <= a + 1
    /\ signed' = [signed EXCEPT ![n] = [set |-> closed[a], rank |-> a + 1]]
    /\ UNCHANGED <<promised, answers, closed>>


Next ==
    \/ \E n \in Node : SignOwn(n)
    \/ \E n \in Node, a \in Attempt : Answer(n, a) \/ Adopt(n, a)
    \/ \E a \in Attempt, s \in Sets : Close(a, s)

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ signed \in [Node -> [set : Sets \cup {None}, rank : Rank]]
    /\ promised \in [Node -> Rank]
    /\ \A a \in Attempt : answers[a] \subseteq AnswerT
    /\ closed \in [Attempt -> Sets \cup {None}]

Certified(s) == Cardinality({n \in Node : signed[n].set = s}) >= Min

NoConflictingCertificates ==
    \A s1, s2 \in Sets : Certified(s1) /\ Certified(s2) => s1 = s2
=============================================================================
