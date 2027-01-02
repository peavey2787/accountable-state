# Release evidence, compatibility and credential rotation

## Release evidence
Every release is built from a clean, committed tree with the committed `Cargo.lock` (`--locked`).

| Artifact | Produced by | What it proves |
| --- | --- | --- |
| `provenance.json` | `node scripts/release-manifest.mjs` | commit, lockfile hash, rustc/cargo versions, builder, artifact hashes |
| `sbom.cdx.json` | same | CycloneDX 1.5 component list from `cargo metadata --locked`, with licenses and registry checksums from `Cargo.lock` (replaces `cargo-cyclonedx`, which is not installed) |
| `SHA256SUMS` | same | the `git archive` tarball, `Cargo.lock`, and every built artifact named on the command line |
| scan result | same, and `node scripts/inspect-release.mjs` | no private key blocks and no local build paths inside artifacts; no key files, VCS data or build output in what git would publish |
| reproducibility | `node scripts/repro-check.mjs` | two independent builds of every package (C ABI and WASM) are byte-identical (paths remapped, `/Brepro` on Windows, `@rpath` install name on macOS, deterministic tars; a mismatching package is kept for comparison and CI uploads it) |
| attestation | `actions/attest-build-provenance` in `.github/workflows/release.yml` | a signed SLSA provenance statement, verifiable with `gh attestation verify <file> --repo <owner>/accountable-state`, binds every published file to the workflow run and commit that built it |

### Packages
`node scripts/package-release.mjs --out DIR` builds, for the host platform:

* `accountable-state-<version>-capi-<os>-<arch>.tar`: the `gv-capi` shared and static libraries,
  `include/gv_proofs.h` and `LICENSE`;
* `accountable-state-<version>-wasm-web.tar`: the `wasm-pack --target web` package.

Tars are written by `scripts/lib-tar.mjs`: sorted entries, owner 0, fixed modes, and every mtime
set to `SOURCE_DATE_EPOCH` or else the commit time, so the same commit gives the same bytes.

### Release workflow
Pushing a tag `v<version>` runs `.github/workflows/release.yml`. It refuses a tag that differs
from the workspace version. On Linux x86-64 and arm64, Windows and macOS, it checks that the
build reproduces, packages and writes the provenance and SBOM. One job then gathers every
package, the SBOM, each platform's provenance, a `git archive` source tarball and `SHA256SUMS`,
attests them and creates the GitHub release. Nothing is uploaded from a developer machine.

`cargo audit` (RustSec) runs in both `run-all` scripts. Accepted advisories, each with its reason, are
listed in `.cargo/audit.toml` (currently RUSTSEC-2026-0620, through `hydra-msg` and p2p-net's `dtls`;
its AVX-512 code is built only by a nightly compiler). The licence of this
workspace and of its Hydra signing dependency is GPL-2.0-or-later ([docs/44](44-LICENSING-AUDIT.md)).

## Compatibility
* **Wire protocol:** `crates/edge/tests/wire_compat.rs` pins the `PipeMsg` tags and requires unknown,
  empty and truncated messages to be refused without a panic. The codec's byte-exact vectors are
  `tests/interoperability/` (checked in Rust and, independently, by `scripts/verify-*.mjs`).
* **On-disk format:** `crates/proof-queue/tests/fixtures/journal-v1.bin` is a journal written by the
  first released format. `tests/migration.rs` requires it to open with its jobs and verdicts, and
  requires the current code to write the same bytes. A format change must add a migration and a new
  versioned fixture; the old fixture is never edited.
* **Corruption on open:** torn tails and bit rot are truncated and reported
  (`a_file_journal_survives_restart_torn_tails_and_bit_rot`); a corrupt signing mark refuses to open,
  because guessing low could re-sign a released tick.

## Credential rotation
Keys never move between roles, and no key is ever shared between matches' trust decisions.

* **Player identity key.** A player is its ML-DSA-65 verifying key. Rotating it creates a new
  participant id, which is a new roster entry: do it between matches by generating a new key,
  registering it with the match organiser, and retiring the old key file. Evidence already issued
  against the old key remains verifiable forever because it carries the key. Each node keeps
  `.signed-through`, `.close-promise` and `.signed-epoch` records beside its storage; delete them
  only together with the old identity, never while keeping the key.
* **Witness keys.** The pinned witness set is part of the node configuration (`Config::witnesses`)
  and of verification (`Equivocation { witnesses }`). To rotate, publish the new set for new matches
  and run old matches to completion under the old set; a witness is never edited in place during a
  match. Witness register cells (`FileCellStore`) belong to one match and are removed with it.
* **Compromise.** Treat a suspected leaked player key as an equivocation risk: stop using it, retire
  it, and keep its evidence. Treat a leaked witness key as a lost fault-tolerance unit: replace it in
  the next set; safety holds while fewer than the quorum threshold are compromised.
* **Never commit key material.** `.gitignore` excludes identity directories, `*.key`, `*.secret`,
  `*-identity/`; `scripts/inspect-release.mjs` fails a release that would include them.

## Network impairment (no WSL)
`crates/accountable-state/tests/tcp_processes.rs` runs three real player processes and four witnesses
over TCP on any OS. Its relay can drop, duplicate, delay and reorder gameplay frames; one test runs
at 5 % loss, 5 % duplication and 30 ms plus up to 60 ms jitter and requires every player to keep
certifying with no accusation. Linux-only `tc netem` runs for the anti-cheat arena stay in that repository.

While an epoch waits for signatures, a node sends its own batch, close and checkpoint again on a
doubling gap: 10 ticks, then 20, 40 and so on up to 640, or half the close timeout when one is set.
The session already retransmits lost frames in order, so a fixed short gap on a lossy link queued
copies faster than the link drained them, and the next epoch's messages waited behind stale ones
until certification stopped (`an_epoch_waiting_for_signatures_resends_with_a_growing_gap`).

`players_survive_repeated_crashes_and_power_cuts_at_random_points` (same file) repeats, under 2 %
loss and duplication with 10 ms plus up to 20 ms jitter: pick a player, a persistence failpoint
(journal write, torn write, sync, compaction, rename, directory sync), an occurrence and an action
(`abort` or `powerloss`, which first discards everything not yet synced), restart it there, then
restart it cleanly. After every cycle the group must catch up and play on with no accusation.
`GV_SOAK_CYCLES` and `GV_SOAK_SEED` set its length and choices; the scheduled `soak` workflow
runs it long.

The soak takes seconds per crash and plays one kind of session.
`crates/edge/src/live/chaos_tests.rs` runs random schedules of loss, crashes and absences on the
in-process network instead, for two-of-three, unanimous and two-player sessions; after each, the
network heals and the players still there must certify on with no accusation. `GV_CHAOS_RUNS` and
`GV_CHAOS_SEED` set how many and which; the same workflow runs 300 new ones of each kind a night.

Real wide-area testing needs two separated networks (for example one machine on and one off a VPN)
and is not run here.

## Concurrency and memory-safety gates
| Gate | How | Status in this environment |
| --- | --- | --- |
| ThreadSanitizer | `scripts/tsan-linux.sh` (nightly, `-Zsanitizer=thread -Zbuild-std`) over the service and worker pool; in `run-all-linux.sh` and the `tsan` CI job; fails if nightly is absent | runs under WSL; no data races |
| Miri | `cargo +nightly miri test -p gv-capi` over every `unsafe` function in the C ABI | runs; it found an out-of-bounds read in a test (a short buffer passed where the contract says 32 bytes) and a real leak (a null output pointer leaked the bytes already produced); both fixed. The full suite takes about 20 minutes under Miri because of ML-DSA |
| AddressSanitizer fuzzing | `cargo fuzz` targets in `fuzz/` | five targets run |
| Mutation testing | `cargo mutants` over `crates/proof-queue`, `host.rs`, `offload.rs`, the C ABI | surviving mutants are killed with tests, never allow-listed |

## Performance
`cargo run --release -p gv-proof-queue --example perf_report` prints a per-component table
(signing, verification, codec, queue submit and verify with an in-memory and a durable journal) and
the game thread's `submit` latency while four workers verify a backlog. Recorded figures are in
[docs/46](46-PERFORMANCE-REPORT.md).
