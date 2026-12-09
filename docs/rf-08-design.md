# RF-08 authorized VM verification

[Issue #8](https://github.com/TravisMa07/ResponseForge/issues/8) requires one fresh sensor alert and one approved, reversible marker on the supplied VM. The integration owner holds this design, the [expected observations](expectations/rf-08.md), contracts, SQLite migrations, CI, shared status and the single coordinated lab run. Base revision for this freeze is `f3e0a0f500d19e724fd3e0b29151e84a40050159`.

## Path and wiring to implement

1. An administrator records a clean baseline on the bound endpoint and generates an approved benign sensor event. Preserve the native Wazuh alert ID and timestamp privately. The configured manager sender retains exact delivery bytes and uses authenticated, CA-verified private transport to POST the native alert. Existing [intake](wazuh.md) binds configured manager, agent ID and hostname to one endpoint and commits the receipt and common case in SQLite.
2. Add an explicit opt-in live workflow configuration. Today RuntimeSettings and the Wazuh intake service require disabled dispatch and an empty provider registry. Preserve that intake-only configuration and existing databases. The new wiring must select only the configured live provider and workflow on a server-owned match. Commit a unique work item with the accepted case so a crash between acceptance and workflow start can be recovered. Reconcile uncertain Shuffle starts on the existing correlation before starting another run. Record the genuine execution ID and authenticated callback on the same case.
3. Shuffle can request a proposal for the single approved marker capability. A separately authenticated human grants or denies the proposal. At reservation time the common core rechecks live mode, actor authority, expiry, proposal, provider, exact endpoint and action. Grant scope comes from private operator configuration. Alert text and callback fields cannot supply commands, paths, targets or authority. Default live dry-run produces zero provider sends.
4. Reserve once in SQLite before transport. Bind the provider request to the existing execution ID and the configured VM. Fix the harmless marker operation in the reviewed provider. Record send attempt/time, actual provider acknowledgement or uncertainty, and the independent endpoint read with its own time, identity and expected marker value. A successful request only establishes the provider response. An unavailable read leaves the effect unverified.
5. Preserve facts across restart. The existing core verification path can set dispatch to acknowledged when verification succeeds. For live evidence, retain the original acknowledgement state independently of the effect and preserve legacy/replay projections. After a timeout or crash after reservation, recovery may read the original endpoint state. It must never replay the effectful request. Emit a redacted case report and record restoration against the pre-run baseline.

## Implementation ownership

All lanes below use the design base SHA above and the frozen observation matrix. Before starting work on changed main, integration records the exact successor base and rechecks the interfaces. No lane has been assigned or started.

| Work ID | Owned files for a future bounded change | Contract and return evidence |
| --- | --- | --- |
| RF-08A expectations | tests/rf08/ | Exercise authenticated normal entry points against a controlled transport and independent observer. Return exact base, changed files, intended failing assertion and output for each matrix row. |
| RF-08B provider | src/responseforge/integrations/wazuh/marker.py | Implement ResponseProvider capabilities, execute and verify for one configured endpoint/action. Execute consumes ApprovedAction. Verify consumes the original ActionExecution and reads independent state. Return focused refusal, timeout and reconciliation results. |
| RF-08 integration | All other production paths, shared tests, configuration, workflow selection, persistence, schemas, reports and CI | Own the atomic case/work binding, start recovery, server-side gate, migrated evidence and end-to-end checks. Review actual diffs and record SHAs, commands, outcomes, objections and open gates. |

## Lab entry and exit

Record the supplied VM identity, OS/architecture, private topology and sender location, administrator grant covering enrollment and specific service/port changes, one permitted action and target, test window, and snapshot/restore or teardown procedure. Confirm disk and map limit, combined Shuffle/Wazuh capacity, private credentials, security-index bootstrap, exact corrected image, CA/SAN bindings and reachability before startup. Use the [operator prerequisites](wazuh-preparation.md) and [profile](rf-07g-profile.md). Stop on a missing prerequisite.

The integration owner correlates timestamps, native alert, case, real Shuffle ID, grant, dispatch and observer evidence. Collect prior state, denial and unchanged state, approved effect and restored state, plus cleanup of owned resources. Keep raw proof and secrets private. Publish a redacted result with exact revisions, versions, platform and remaining gaps. Qualify Windows separately when targeted. Issue #8 remains open until the full authorized path and recovery are observed.

### Durable workflow delivery interface

An optional private wazuh_workflow selects one exact endpoint, native rule ID and reviewed Shuffle workflow. On first acceptance, commit its run UUID, origin and reviewed version/hash with the case. A duplicate cannot backfill a job after a configuration change. An authenticated analyst resumes via POST /v1/incidents/{incident_id}/wazuh/workflow with no routing arguments. A reserved or uncertain delivery keeps the same run UUID for lookup through the existing Shuffle reconciliation route. Direct starts must enforce the same stored binding. The source credential cannot launch a workflow.
