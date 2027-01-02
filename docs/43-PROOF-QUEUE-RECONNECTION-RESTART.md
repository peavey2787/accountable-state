# Proof queue, reconnection and restart safety

## Durable proof queue (`gv-proof-queue`)
Evidence verification runs off the gameplay path. Jobs are journal-first: a state change is
durable before it is acted on, so a crash replays to the same state. Verifier families:
signed inputs, commitments, recovery certificates, equivocation, transitions. Overload sheds
`Low` priority first; `High` (evidence that can convict or clear) is only refused at the hard
capacity. A timeout is `Expired`, never certification. Backends: `FileJournal` (native),
`MemJournal` (tests), `OutboxJournal` (WASM: the host persists the blobs it takes, a full outbox
makes the queue refuse work). The browser binding is `adapters/wasm` (`ProofQueue`), validated
with `wasm-pack test --node` in both `run-all` scripts.

## SDK offload (`accountable_state::offload::ProofOffload`)
The node queues the equivocation evidence it produces (`WitnessOut::Evidence`, `Family::EQUIVOCATION`,
`High` priority) instead of verifying it inline; gameplay never waits on proof work. `findings()`
returns the convictions the queue has proven for this match and flags a gap if the event feed was
trimmed; `acknowledge` forgets a finding once it has been acted on. Duplicates and non-evidence
output are not queued.

## Native engine adapter (`adapters/c`, crate `gv-capi`)
A C ABI (`include/gv_proofs.h`) over `HostQueue`: opaque `GvQueue` handle, library-allocated
`GvBuffer` released with `gv_buffer_free`, status codes (`Ok`, `NullArgument`, `Invalid`,
`NotFound`, `Panicked`), per-thread `gv_last_error`. Panics are contained at the boundary and null
pointers are refused. The host supplies the clock and stores the blobs from `gv_queue_take_writes`.
`scripts/capi-dotnet-smoke.{cmd,sh}` builds the library and drives it through .NET P/Invoke, the
same mechanism Unity (Mono/IL2CPP) uses.

| Engine path | Status |
| --- | --- |
| WASM / browser | Verified (`wasm-pack test --node`) |
| C ABI from Rust tests | Verified (`adapters/c/tests/capi.rs`) |
| Unity-style .NET P/Invoke | Verified with the .NET SDK; a required gate that fails if `dotnet` is absent |
| Unity editor / IL2CPP player build | NOT RUN: editor not installed |
| Unreal (C++ module including `gv_proofs.h`) | NOT RUN: Unreal and a C/C++ compiler not installed |
| Godot (GDExtension) | NOT RUN: Godot and a C/C++ compiler not installed |

## Individual-peer reconnection
`PipeMsg` resume (tag 15) with incarnation fencing. Peer events: `Down`, `Resumed`,
`Superseded`, `CaughtUp`, `GraceExpired`. A single peer dropping does not abort the session.
`tests/tcp_processes.rs` runs real OS processes over TCP, including kill and restart.

## Restart safety
A node persists a signing watermark (`.signed-through`) before it releases any batch, and before
a witness hears of the log head that covers it, and resumes at `max(replica tick, watermark)`, so a
restart never signs a second, different batch for a window it already signed. Equivocation is judged on the signed record: ML-DSA signatures are
randomized, so the signature-inclusive digest of two honest signings differs and must not be
compared.

The same file keeps the 16 most recent signed batches. On restart they are sent again unchanged
(`Pipeline::restore_own_batches`: same bytes, no new signature), which lets a match whose every
process died in the middle of an epoch certify afterwards. They also say what the node played: when
an epoch ended inside one of them, the node signs the remaining ticks again with the same inputs
(`Pipeline::recall_signed_through`), which contradicts nothing. If a signed tick is in none of
them, nothing is signed below the watermark (`Pipeline::forbid_signing_below`).

With a witness quorum the claim the witnesses store names the last tick the node signed
(`through_tick`). A node whose storage was lost signs nothing before that tick, because it cannot
know what it signed there; it still answers votes, signs checkpoints and catches up.

A signed message leaves once the witnesses hold a head that covers what it contains. Each batch and
checkpoint a node signs is an entry of the log behind that head, so new ones need a new head, and
sending an old one again needs nothing from the witnesses. The messages of a sealed window and the
answer in a close vote that nothing is signed are in no log: each waits for a head committed after it
was first made, so a process that a newer one of the same player has replaced cannot release it
(`a_replaced_process_answers_no_vote`).

A restarted node replays the certified archive it saved (rewritten every second) before it rejoins,
and fetches only the epochs certified since from its peers. Peers keep just the newest
`sync_history_epochs` (256) in memory, so a node that resynced from genesis could not rejoin a long
match: the crash soak stalled exactly there, about 256 epochs in
(`a_restarted_node_resumes_from_the_archive_it_saved`).

A node that starts from a restored chain keeps asking its proven peers, every 20 ticks, until one
answers that it holds no newer certified epoch; only then does it report `CaughtUp`. A node
restarted straight after a crash is often already at the group's head, or gets there by certifying
with the group, so a rule that reported `CaughtUp` only after fetching epochs left it waiting
forever; the soak timed out on exactly that
(`a_process_restarted_at_the_head_still_reports_that_it_caught_up`).

A peer is served and believed only after it proves key possession by signing the nonce of a
challenge. A lost challenge or proof is covered by sending the challenge again every 20 ticks, with
the same nonce until it is answered. On a loaded machine a proof can take longer than that to
arrive, and a repeat that replaced the nonce made every proof answer a stale one: the peer was never
proven, never served epochs and never reported `CaughtUp`, which the soak hit on runs pinned to two cores
(`a_proof_slower_than_the_challenge_repeat_still_proves_the_peer`).

The pipeline starts the close timer from the local clock, and a restarted one starts that clock at
the tick it resumes from. It drops batches that start before the window once an epoch finishes,
timer included, so a late longer batch is never compared with the next window's batch and misread
as equivocation.

## Closing an epoch
A close is a numbered vote, not one node's decision: each signer durably promises not to answer
a lower attempt (`.close-promise`) and reports the set it already signed, and the coordinator
adopts the highest-ranked reported set. A node that completed an epoch naturally and a
coordinator closing it over fewer batches therefore cannot fork it ([42](42-REMAINING-GAPS.md)
gap 6a, `spec/CloseVote.tla`).

When each attempt starts is in `crates/edge/src/live/pipeline/attempts.rs`. A node that answers a
later attempt than its own count goes on from that one, so the vote does not depend on the node
that had waited longest staying alive. A coordinator first sends the batches it would close with: a
peer that lost them would not know that the epoch is waiting, and would answer nothing. A restarted
coordinator never takes up the attempt its earlier process promised, since that process may have
closed the epoch at it already.

A coordinator closes only when the signers that answered can certify the epoch without the others,
and the others had time for a second answer. A node that signed a set cannot sign another, so an
epoch closed without asking it can lack a signature for good. In a unanimous session, every 1v1
included, that means everyone is asked.

The signed set is durable too: before a node's checkpoint leaves, the release hook records the
batch set behind it (`.signed-epoch`), and a restarted process signs that epoch again from the
same set and reports it to the vote (`Pipeline::restore_signed_epoch`). Without it, a process that
crashed after signing promised afresh and signed the close's smaller set as well, two checkpoints
for one epoch: the crash soak saw honest players accused of equivocation that way, and epochs
stalled when the two sets split the signatures
(`a_process_that_crashed_after_signing_signs_the_same_set_again_and_reports_it`).

## Why certification could stop
Certification stopped for good in 7 of 72 nightly soaks of 1.0.0, while play went on. Those runs
showed the first six causes below. The next two came from random schedules on the in-process network
(`crates/edge/src/live/chaos_tests.rs`), which also cover unanimous and two-player sessions; the soak
only plays two of three. The last two came from running the soak on a machine with no CPU to spare,
where the witnesses answered slowly; some of the random schedules now play with a slow witness. Each
cause has a test in `crates/edge/src/live/liveness_tests.rs` or the file named.

| Cause | Now |
|---|---|
| A restarted node's pipeline clock started at 0, so a batch it sent again looked as old as the match. Past tick 15,360 (256 attempts of 60 ticks) the attempt number overflowed: the node neither closed the epoch nor answered a close. Six of the seven runs froze past that tick. | The clock starts at the tick the node resumes from. |
| The same overflow without a restart, once an epoch had waited 256 attempts, e.g. for a player whose connection was gone for five minutes. | Attempts get longer with the wait and do not run out. |
| A node far ahead in its count died during the vote; the others could not coordinate until they had waited as long. | They count on from the attempt they answered. |
| The only batch of an epoch was lost on its way to a node that had none of its own to send. | The coordinator sends the batches again with each attempt. |
| A restarted node could not sign below its earlier process's clock, which is ahead of what that process had signed; with two such nodes nobody signed. | The floor is the last signed tick (`quorum_tests.rs`), and the recorded batches are signed on from (`tests/witnessed.rs`). |
| A node finished an epoch with a peer's signature, while its own was lost and it had nothing later to send: the peer never learned that it was behind. | It is sent the epochs it lacks. |
| A node that answered a batch late signed the same window a second time. Signatures are randomized, so nodes that held different copies computed different input roots and never agreed; after a crash an honest node could even be accused of two checkpoints for one epoch. | A window is signed once, and that batch is sent again. |
| A coordinator closed before a signer that had already signed another set answered; in a unanimous session it asked nobody. | It closes only as described [above](#closing-an-epoch). |
| Every message waited for a witnessed head newer than itself, copies and close proposals included. With slow witnesses a proposal and its answers took longer than an attempt, and sending them again kept the witnesses busy. | A message waits only for a head that covers what it contains. A later attempt voids the answers to an earlier one, so a coordinator goes on with its attempt past its turn, and when an attempt comes to nothing, the nodes that took part leave the next one alone for twice as long. |
| An unanswered request to the witnesses was sent again every 30 ticks. Witnesses slower than that got ever more copies and fell further behind. | The gap between copies doubles while there is no answer, up to 240 ticks, or to the time the last answer took if that is more (`crates/edge/src/live/resend.rs`). |

## Other gates
Miri, ThreadSanitizer and the other concurrency and memory-safety gates, and where each runs, are
listed in [45](45-RELEASE-AND-OPERATIONS.md). No run crosses real separated networks
([42](42-REMAINING-GAPS.md) gap 3).
