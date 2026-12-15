# RF-08 qualification ledger

The offline [design](rf-08-design.md) and [behavioral expectations](expectations/rf-08.md) start on December 9, 2026 at verified RF-07 merge `f3e0a0f500d19e724fd3e0b29151e84a40050159`. The RF-07 closeout is under review in [PR #36](https://github.com/TravisMa07/ResponseForge/pull/36). This freeze defines the required live wiring and evidence. At the freeze, implementation and all lab evidence were pending. The entries below record subsequent offline implementation and qualification. Issue #8 stays open.

The design change was checked with `make check` using Python 3.12.12 on macOS ARM64. This checks documentation integrity. The integration owner will record the freeze commit as the expectation revision when implementation starts.

## Live acknowledgement and reconciliation

Expectation freeze `18a5475`, implementation base `4edf434`. At test freeze `0ce96a8`, authenticated live-mode HTTP dispatch, restart and read-only reconciliation exposed a lost acknowledgement being rewritten to acknowledged. Two controls passed and the intended assertion failed. The initial test collection needed a package marker before this red was observed.

The common execution validator and reconciliation now retain live dispatch state when independent verification succeeds. Under macOS ARM64, Python 3.12.12 and PowerShell 7.7.0, the working implementation over `0ce96a8` passed the three focused HTTP cases, `make qualify` (3,181 tests) and `uv build --offline --no-build-isolation`. Controlled transport and observer results cover recovery semantics. The owner confirmed there is currently no supplied VM.

## Durable native workflow reservation

Parent implementation `d71e2ee`, expectations `eebe4ad`. Three HTTP cases initially failed on the missing native workflow route. The implemented match binds the source receipt, incident, full reviewed selection, Shuffle origin and unique run before intake commits. The controlled wire tests reopen SQLite after intake, redeliver identical bytes, exercise an unauthorized source and substituted run ID, and count one outbound start in the accepted and lost-reply cases. A nonmatching native rule retains its case without a work item. Working-tree qualification on macOS ARM64 with Python 3.12.12 and PowerShell 7.7.0 passed 3,184 tests, all remaining make qualify checks and the offline wheel/sdist build. A typecheck finding about a reused local name was corrected before that pass.

## Marker, callback and endpoint observation

Design freeze `dd68500` on workflow implementation `6c8e1e7`. The production callback previously refused the live execution mode; its live graph-binding test failed before opt-in support. The core now prepares a single endpoint-bound proposal after authenticated callback and finished Shuffle graph reconciliation. The fixed provider, independent observer, restoration readback, report and [POSIX receiver](rf-08-operator.md) are connected through the normal file configuration and HTTP routes.

Ten controlled HTTP scenarios execute native intake, workflow start/callback/poll, human decision, marker handling and restart. They cover denial, expiry at dispatch, dry-run, unchanged preexisting marker, failed observation, mismatched content, missing effect, wrong manager acknowledgement, lost reply and success. The actual receiver writes to a temporary local directory in these tests. Report and readback checks cover denial/absence and observed restoration after removal. Observations in this suite use injected wire responses. A supplied endpoint, actual Wazuh service and genuine live-mode Shuffle execution remain unverified.

Two additional concurrent reconciliation cases failed when independent verification completed before the manager reply. The live core now merges the later acknowledgement or timeout with the earlier effect observation. The focused suite retained both facts across separate SQLite connections without a second send.

Exact implementation `ed8b2ecf8ef323a042f4d1815992a162fd2e2dad` passed `make qualify` with 3,197 tests, zero skips and one Starlette deprecation warning. Ruff, strict mypy, contract/schema, fixture, Shuffle and documentation checks passed. `uv build --offline --no-build-isolation` produced both distributions on macOS ARM64 with Python 3.12.12 and PowerShell 7.7.0. These are offline results.

## Coordinated driver and offline lab checks

The driver freeze follows marker PR #40 at `2e8b740`. The bounded operator process can discover work committed before restart. It uses distinct nonhuman analyst and executor identities. The existing ten case scenarios now run successive driver passes on independently reopened SQLite connections in addition to the HTTP assertions. They exercise pending vendor/callback evidence, human approval wait, denial, expiry, dry-run, success and uncertainty, with at most one effectful send. A private file configuration and a one-second empty window exercise the actual process entry point.

The observer additionally passed a real loopback TLS handshake and read, redirect refusal, wrong-CA and wrong-hostname failures under a hostile proxy setting. The receiver refused an extra argument, path traversal, wrong command, writable directory, oversize input, symlink and existing marker while preserving the original directory contents. A corrupted acknowledgement timestamp initially entered the redacted report as free text. The regression now requires schema-valid, correlated timestamps before projection. These checks used ephemeral local credentials, sockets and directories. The owner confirmed no VM is currently available; live alert, native live-mode Shuffle run, real manager acknowledgement, endpoint observation and authorized teardown remain open.

Exact driver implementation `016677725e119303c4e26802ac9185cd4ccdca18` passed `make qualify` on December 9, 2026, macOS 26.5.1 ARM64, Python 3.12.12, uv 0.13.6 and PowerShell 7.7.0. All 3,206 tests passed with zero skips and one Starlette deprecation warning. Ruff, strict mypy, schema/example checks, fixture and Shuffle plan checks and documentation checks passed. `uv build --offline --no-build-isolation` produced the 0.1.0 source distribution and wheel. Archive inspection found the driver in both (381 and 68 members respectively) with no handoffs, private .local inputs, SQLite files or CA key by those names. The initial archive-name sweep also selected the build directory's .gitignore; inspection of the two distribution files passed. No production credentials, installed sensor, signed-in manager or live-mode Shuffle instance were used.

## December 15 private Linux trial

On a disposable ARM64 Ubuntu 24.04 endpoint, Wazuh 4.14.10 registered agent 001 as active. A native alert reached the live core through the manager Integrator. Retrying the exact delivery returned HTTP 200 with the original case ID. The original standalone worker and callback launched, but its injected bridge address and ephemeral port failed the live origin check. Separate native alerts exposed the sender's rejection of a signed negative filename suffix. Neither failure produced an endpoint effect.

The trial also required private API certificate copies in the manager's writable TLS volume, local-only enrollment service, and a sender configuration directory without group write permission. The initial mount layout and indexer role provisioning remain deployment limitations. These observations do not qualify the packaged profile as shipped.
