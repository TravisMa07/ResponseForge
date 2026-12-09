# RF-09 fresh-clone replay qualification

[Issue #9](https://github.com/TravisMa07/ResponseForge/issues/9) allows replay qualification before the live milestone. On December 9, 2026, the integration owner cloned main from GitHub into a new directory. The clean checkout resolved to `68af468e94bd23f56cc5797a6052d89d540d3401`, the [RF-08 implementation merge](https://github.com/TravisMa07/ResponseForge/pull/41). The [hosted main qualification](https://github.com/TravisMa07/ResponseForge/actions/runs/48237490169) also passed on this revision.

## Environment and checks

On macOS 26.5.1 ARM64, uv 0.13.6 created a new Python 3.12.12 environment with `uv sync --locked --offline` using the existing package cache. PowerShell 7.7.0 was on PATH. `make qualify` passed 3,206 tests with zero skips and one Starlette deprecation warning. Ruff, strict mypy, schema/example checks, fixture hashes, Shuffle plan and documentation checks passed. `uv build --offline --no-build-isolation` produced both distributions.

`make doctor PYTHON=.venv/bin/python` passed its read-only prerequisite checks. Docker client and server reported 29.8.0, Compose v5.5.1, and the selected engine reported 15 CPUs and 8,318,844,928 bytes. No containers were needed for this replay qualification. Cold-cache dependency acquisition and full Docker deployment remain separate gates.

## Startup, report, teardown and persistence

The operator generated a new private configuration with `python -m responseforge --init-config .local/config.json`. Twice, the operator started the locked interpreter with `python -m responseforge --config .local/config.json --port "$port"` on a free loopback port. Health and readiness returned 200. The incident list returned 401 without credentials and 200 with the generated analyst credential. Each owned process exited after termination and a connection to its port was refused. The standalone API used its default SQLite file. Replay used the distinct case and mock databases in the [replay runbook](replay.md).

Each replay below ran as a new CLI process. For the first three, use the suspicious fixture example in the runbook with the same source ID, database paths and output directory. For the last three use separate case and mock state for each trial. Set the matching fixture filename and source ID for benign and incomplete. Keep the generated files private.

| Input and decision | Case report | Persisted simulated effect receipts |
| --- | --- | --- |
| Suspicious, default | AWAITING_APPROVAL | 0 |
| Same input, approve | RESOLVED, verified simulated effect | 1 |
| Same state after API teardown and restart, approve again | Same case ID and verified simulated effect | 1 |
| Fresh suspicious case, reject | RESOLVED, human rejected | 0 |
| Benign, default | RESOLVED, no supported action | 0 |
| Incomplete, default | RESOLVED, no supported action | 0 |

All six calls produced both HTML and JSON reports. Each JSON report recorded simulated=true and verified_live=false. A direct SQLite read after the rerun found one incident, proposal, approval and execution in the approved case database. The mock database held one receipt. Generated credentials, reports and databases stayed outside Git.

## Analyst effort estimate

There were zero timed analyst sessions. For planning only, consider one eligible suspicious replay case in an already running environment, with one evidence review, one human decision and one case report. These task durations are illustrative assumptions in hands-on minutes.

| Task | Manual | Assisted |
| --- | ---: | ---: |
| Locate and correlate the source event and target | 2–5 | 1–2 |
| Review evidence, missing facts and proposed scope | 2–4 | 1–3 |
| Make and record the same approval decision | 1–2 | 1–2 |
| Assemble or review the redacted report | 2–4 | 1–2 |
| Total | 7–15 | 4–9 |

Subtracting the independent range endpoints gives an estimated range of **2 additional minutes to 11 minutes saved per eligible case**. Setup, automation runtime and approval waiting are excluded on both paths. No productivity improvement was measured. A measured claim requires paired analyst timings on equivalent tasks.

Full release readiness still requires RF-08 live evidence, deployment-specific startup and teardown qualification, and an owner release decision.
