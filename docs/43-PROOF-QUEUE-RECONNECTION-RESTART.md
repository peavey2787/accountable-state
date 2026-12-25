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
A node persists a signing watermark (`.signed-through`) before releasing any batch and resumes
at `max(replica tick, watermark)`, so a restart never signs a second, different batch for a
window it already signed. Equivocation is judged on the signed record: ML-DSA signatures are
randomized, so the signature-inclusive digest of two honest signings differs and must not be
compared.

The same file keeps the released batches whose epoch is not yet certified. On restart they are
sent again unchanged (`Pipeline::restore_own_batch`: same bytes, no new signature), because the
ticks they cover are never signed a second time and an epoch needs every submitter's batch. This
is what lets a match whose every process died in the middle of an epoch certify afterwards.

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

The pipeline also enforces the floor in memory (`Pipeline::forbid_signing_below`, seeded from the
watermark), starts the close timer from the local clock rather than from a tick number (a
restarted node would otherwise close its epoch alone at once), and drops batches that start
before the window once an epoch finishes, so a late longer batch is never compared with the next
window's batch and misread as equivocation.

## Closing an epoch
A close is a numbered vote, not one node's decision: each signer durably promises not to answer
a lower attempt (`.close-promise`) and reports the set it already signed, and the coordinator
adopts the highest-ranked reported set. A node that completed an epoch naturally and a
coordinator closing it over fewer batches therefore cannot fork it ([42](42-REMAINING-GAPS.md)
gap 6a, `spec/CloseVote.tla`).

The signed set is durable too: before a node's checkpoint leaves, the release hook records the
batch set behind it (`.signed-epoch`), and a restarted process signs that epoch again from the
same set and reports it to the vote (`Pipeline::restore_signed_epoch`). Without it, a process that
crashed after signing promised afresh and signed the close's smaller set as well, two checkpoints
for one epoch: the crash soak saw honest players accused of equivocation that way, and epochs
stalled when the two sets split the signatures
(`a_process_that_crashed_after_signing_signs_the_same_set_again_and_reports_it`).

## Other gates
Miri, ThreadSanitizer and the other concurrency and memory-safety gates, and where each runs, are
listed in [45](45-RELEASE-AND-OPERATIONS.md). No run crosses real separated networks
([42](42-REMAINING-GAPS.md) gap 3).
