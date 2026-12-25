# 47 API Stability and Versioning

From 1.0.0 the project follows [Semantic Versioning](https://semver.org). Every workspace crate
shares one version (`[workspace.package]` in `Cargo.toml`); a release is the tag `v<version>`.

## What is frozen

| Surface | Compatible within a major version means |
|---|---|
| Rust API of the published crates (the `accountable-state` facade and the `gv-*` crates it re-exports) | code that compiles against `1.x.0` compiles against every later `1.y.z` |
| C ABI (`adapters/c/include/gv_proofs.h`, `gv-capi`) | existing functions keep their symbol, signature and meaning; functions may be added |
| WASM binding (`gv-wasm`, the JavaScript API of the browser package) | existing exports keep their names, arguments and results |
| Wire and evidence formats (`GV-EVIDENCE-PACKAGE/V1`, `GV-WITNESS/V1`, pipeline tags 1 to 17, [34](34-WIRE-FORMATS.md)) | bytes written by any 1.x release are read by every later 1.x release; a new message gets a new tag, never a new meaning for an old one |
| Durable storage (watermark, close promise, signed epoch, journals, record files) | a store written by any 1.x release opens under every later 1.x release (`tests/migration.rs`) |

A change that breaks any row needs a new major version.

## Room for growth

These enums are `#[non_exhaustive]`, so adding a variant is not a breaking change: events
(`Event`/`PipeEvent`, `PeerEvent`, `AuditEvent`, `ExportEvent`), verdict vocabulary (`Status`,
`ViolationKind`, `SuspicionKind`, `FraudKind`, `PackageKind`), protocol messages (`PipeMsg`) and
every error type. Hosts match them with a wildcard arm. `Output` (send or event) and the
configuration inputs (`Role`, `Ordering`, `Certification`, `WitnessMode`, `ActionOrdering`, `Peer`,
`Dest`) are closed: changing them is a major release.

## Enforcement

`node scripts/semver-check.mjs` runs `cargo-semver-checks` over every published crate against the
newest tag of the current major version, and fails on any breaking change. The script is part
of both `run-all` scripts and of CI. Until `v1.0.0` is tagged there is nothing to compare against,
and the script says so explicitly.
Wire and storage compatibility are enforced by `tests/wire_compat.rs` and `tests/migration.rs`.

## Not covered

Items marked `#[doc(hidden)]`, the `fault-injection` feature, test helpers, examples, the
`fuzz` crate and the command-line output of the example binaries carry no stability promise.
Behaviour fixed for safety is not a compatibility break. For example, 1.0.0 rejects
minority-threshold rosters, which [35](35-ACCOUNTABILITY-GUARANTEES.md) shows could fork.

## Upgrading from 0.1.0
1.0.0 breaks 0.1.0 in these places:

* **Wildcard arms.** The enums listed under *Room for growth* are `#[non_exhaustive]`; a `match`
  on one outside this workspace needs a `_` arm.
* **Majority thresholds.** `Session::new` refuses, with `SessionError::Policy`, a `Threshold` or
  `Authority` policy whose minimum is not more than half of the signers (an `Authority` policy is
  exempt when the roster has authorities). Raise the minimum
  ([35](35-ACCOUNTABILITY-GUARANTEES.md#limits)).
* **Close vote on the wire.** Tags 16 `CloseProposal` and 17 `CloseAck` are new, and a close now
  comes from a numbered attempt. A 0.1.0 peer cannot take part in a 1.0.0 match.
* **New durable files.** Each node keeps `.close-promise` and `.signed-epoch` files beside its
  storage; deleting either while keeping the identity can let the node vote against its own
  promise or sign a second checkpoint for an epoch. Treat them like `.signed-through`.
* **Restarts replay the saved archive.** With `Config::resume` unset, `open` replays the
  certified archive the node saved at its storage base instead of starting empty (peers keep only
  recent epochs, so a node that started empty could not rejoin a long match). A file there that
  does not decode refuses to open with `OpenError::Storage`; storage reused for a different match
  refuses with `OpenError::Recovery`.
