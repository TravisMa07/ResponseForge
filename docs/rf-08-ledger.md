# RF-08 qualification ledger

The offline [design](rf-08-design.md) and [behavioral expectations](expectations/rf-08.md) start on December 9, 2026 at verified RF-07 merge `f3e0a0f500d19e724fd3e0b29151e84a40050159`. The RF-07 closeout is under review in [PR #36](https://github.com/TravisMa07/ResponseForge/pull/36). This freeze defines the required live wiring and evidence. Implementation, behavioral red, authorized lab run and Windows-specific qualification remain pending. Issue #8 stays open.

The design change was checked with `make check` using Python 3.12.12 on macOS ARM64. This checks documentation integrity. The integration owner will record the freeze commit as the expectation revision when implementation starts.

## Live acknowledgement and reconciliation

Expectation freeze `18a5475`, implementation base `4edf434`. At test freeze `0ce96a8`, authenticated live-mode HTTP dispatch, restart and read-only reconciliation exposed a lost acknowledgement being rewritten to acknowledged. Two controls passed and the intended assertion failed. The initial test collection needed a package marker before this red was observed.

The common execution validator and reconciliation now retain live dispatch state when independent verification succeeds. Under macOS ARM64, Python 3.12.12 and PowerShell 7.7.0, the working implementation over `0ce96a8` passed the three focused HTTP cases, `make qualify` (3,181 tests) and `uv build --offline --no-build-isolation`. Controlled transport and observer results cover recovery semantics. The owner confirmed there is currently no supplied VM.

## Durable native workflow reservation

Parent implementation `d71e2ee`, expectations `eebe4ad`. Three HTTP cases initially failed on the missing native workflow route. The implemented match binds the source receipt, incident, full reviewed selection, Shuffle origin and unique run before intake commits. The controlled wire tests reopen SQLite after intake, redeliver identical bytes, exercise an unauthorized source and substituted run ID, and count one outbound start in the accepted and lost-reply cases. A nonmatching native rule retains its case without a work item. Working-tree qualification on macOS ARM64 with Python 3.12.12 and PowerShell 7.7.0 passed 3,184 tests, all remaining make qualify checks and the offline wheel/sdist build. A typecheck finding about a reused local name was corrected before that pass.
