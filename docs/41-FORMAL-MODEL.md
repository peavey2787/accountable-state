# Formal model (TLA+ / TLC)

`spec/Accountability.tla`, run by `scripts/model-check.sh` (TLC; `--negative` for the
expected-failure configs). Results are bounded model checking only; **nothing here is an
unbounded proof.**

## Results actually obtained
| Config | Participants | Result |
|---|---|---|
| n2 | 2 | PASS, 118,435,201 generated / 3,988,334 distinct, 0 left (about 10 min) |
| n3 | 3 players + 1 witness | PASS, 68,550,454 generated / 1,815,099 distinct, 0 left on queue |
| n2_live | 2 players + 2 witnesses, spec `Fair` | PASS, 43,503,010 generated / 1,155,063 distinct, 0 left; includes `EquivocationConverges` |
| neg_nopin, neg_nowal | negative | fail as expected (violate `NoSelfEquivocation`) |
| close_n3 (`CloseVote.tla`) | 3 signers, quorum 2, 2 candidate sets, attempts 0..2 | PASS, 466,741 generated / 98,632 distinct, 0 left |
| close_n4 (`CloseVote.tla`) | 4 signers, quorum 3, 2 candidate sets, attempts 0..2 | PASS, 43,314,465 generated / 6,805,296 distinct, 0 left; with attempts 0..3 it did not finish (108M distinct, 35M queued after 50 min) |
| close_neg_minority | 4 signers, quorum 2 | fails as expected (violates `NoConflictingCertificates`): why thresholds must be a majority |
| n5_exploratory | 3 players + 2 witnesses | **did not complete**: 12.49M distinct states, 4.15M queued at a 2400 s cap, no violation seen; not a result |

## Properties checked
Invariants: TypeOK, NoVerdictAgainstCorrect, EveryProofIsEvidence, TimeoutIsNotProof,
NoConflictingAccepted, InvalidNeverProves, NoSelfEquivocation. Action properties:
AnsweredStaysAnswered, ChallengeOpenedOnce. Liveness: EquivocationConverges.
`CloseVote.tla`: NoConflictingCertificates (no two certificates for one epoch over different
batch sets), with signers that crash, keep their promise durably and answer any attempt not
below it, and a coordinator that must adopt the highest-ranked set reported to it. The model checks
safety only; that a close is eventually reached is tested ([43](43-PROOF-QUEUE-RECONNECTION-RESTART.md#closing-an-epoch)).

Model: one contested slot per signer, statements with values 1..3, Byzantine signers and
witnesses, lossy relay, crash/recover, one challenge id. Validity reads signatures only, so
witness votes cannot affect it.

## Liveness assumptions
Weak fairness of Relay and Derive: messages between correct nodes are eventually delivered.

## Implementation correspondence
`NoSelfEquivocation` holds only with both PinCheck and PinsWriteAhead (the negative configs show
the failure without either). The implementation provides both: anchored recovery checks pins
([39](39-ANCHORED-RECOVERY.md)), and nothing signed leaves the process before the write-ahead
store has committed it (`Auditor::make_durable`, exercised at every kill boundary by
`live/writeahead_tests.rs`). This holds only when a `TrustStore` is attached.

## Separation of claims
* Cryptographic assumptions (ML-DSA-65 unforgeability, SHA-256): assumed, not modeled.
* Model-checked: the table above, within its bounds.
* Executable tests: cargo tests, filesystem crash tests, real-process witness runs.
* Unverified deployment assumptions: real WAN, clocks, host integrity.
