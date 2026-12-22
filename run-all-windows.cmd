@echo off
setlocal
cd /d "%~dp0"
REM 1. Reproducible release validation: exactly the committed Cargo.lock.
REM Known-vulnerable dependencies fail validation (RustSec advisory database).
cargo audit || exit /b 1
REM Formatting is checked, never rewritten: formatting errors must cause failure.
cargo fmt --all -- --check || exit /b 1
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings || exit /b 1
cargo test --workspace --all-targets --all-features --locked || exit /b 1
REM Browser/WASM: lint the wasm target and run the binding inside a real WebAssembly runtime.
cargo clippy -p gv-wasm --target wasm32-unknown-unknown --locked -- -D warnings || exit /b 1
where wasm-pack >nul 2>nul
if errorlevel 1 (
  echo FAIL: wasm-pack is required for the WASM binding tests
  exit /b 1
)
pushd adapters\wasm
wasm-pack test --node || (popd & exit /b 1)
popd
REM Every gate below is required: a missing tool is a FAIL, never a silent skip.
where node >nul 2>nul
if errorlevel 1 (
  echo FAIL: Node.js is required for the independent JS vectors
  exit /b 1
)
node scripts\verify-vectors.mjs || exit /b 1
node scripts\verify-event-codec.mjs || exit /b 1
node scripts\bench-packing.mjs || exit /b 1
REM Release gates: API freeze (cargo-semver-checks), reproducible packages, nothing private shipped.
where cargo-semver-checks >nul 2>nul
if errorlevel 1 (
  echo FAIL: cargo-semver-checks is required for the API freeze gate
  exit /b 1
)
node scripts\semver-check.mjs || exit /b 1
node scripts\repro-check.mjs || exit /b 1
node scripts\inspect-release.mjs || exit /b 1
REM Browser matrix: the WASM binding inside real headless browsers.
node scripts\wasm-browsers.mjs firefox edge || exit /b 1
REM Protocol models: TLC over every TLA+ configuration (needs Java and bash).
bash scripts/model-check.sh || exit /b 1
bash scripts/model-check.sh --negative || exit /b 1
REM 2. Compatibility with the newest p2p-net main (Cargo.lock is left unchanged).
call scripts\newest-main-compat.cmd || exit /b 1
REM 3. Engine host smoke: Unity-style .NET P/Invoke of the C ABI.
call scripts\capi-dotnet-smoke.cmd || exit /b 1
