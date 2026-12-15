# RF-08 marker lab

Offline checks cover the application, sender-to-case contract, callback client, POSIX receiver and marker provider. The private Linux VM run passed denial, verified marker and restoration. [Design](rf-08-design.md) · [Results](rf-08-ledger.md)

## Prepare the isolated environment

Record the administrator grant, VM identity, OS, private topology, permitted marker and test window, baseline snapshot and recovery procedure. Resolve the combined capacity and private bootstrap prerequisites in the [deployment profile](rf-07g-profile.md). Keep credentials, raw alerts, execution snapshots, endpoint evidence and the SQLite file private. Use a dedicated lab database and workflow.

On a POSIX endpoint with Python 3, the original [stateless receiver](../tools/wazuh-marker/responseforge-marker) consumes a single Wazuh add message. It exclusively creates one UUID-named file under /var/lib/responseforge/rf08. Provision that directory and all ancestors under administrator control. The directory owner must be the receiver's effective UID. Grant a separate read-only observer access through group permissions, including the service umask. The receiver refuses an existing name. Install it only under the specific enrollment and service-change grant.

Register the fixed executable as a Wazuh command. Check the actual manager mapping in etc/shared/ar.conf for responseforge-marker0 and verify that automatic alert rules cannot run it. Scope the manager API principal's active-response:command permission to the one exact agent. Check the registered agent ID and endpoint hostname against the enrolled machine. The manager response confirms queuing for that agent. [Pinned manager implementation](https://github.com/wazuh/wazuh/blob/6e7835b4880c3210ef30e855a6bb43432be792e1/framework/wazuh/active_response.py)

Provide a separately administered, private, read-only HTTPS mapping on the endpoint's exact hostname from /rf08/{uuid} to that directory. Disable caching, redirects, directory listing and writes. Restrict access to the authorized observer network. Confirm a named missing file yields 404, while missing credentials, an unavailable origin or misrouting cannot yield a synthetic 404. Use the dedicated CA and the endpoint's SAN. This requires operator-provided infrastructure. Record versions, reachability, trusted identities and the original endpoint baseline before the trial.

The corrected Orborus starts each worker on the project’s private Docker network. Each callback joins its own worker’s network namespace and reaches its loopback listener. Record authorization for the backend, Orborus and the worker to use the disposable engine socket. The callback container itself requires only its read-only configuration volume.

## Bind the private configuration

Use the [native source configuration](wazuh.md), the reviewed [Shuffle configuration](shuffle.md) and a single callback-node workflow. Pin its imported UUID, version and actual graph SHA. For the installed callback app set mode to live, workflow_ids to that one UUID, workflow_graphs to its UUID-to-SHA mapping, and shuffle_backend to http://127.0.0.1:33333 for the corrected standalone worker. Provision base_url, api_key and ca_file for the private core TLS callback. The app and core both require the reviewed graph. Build from the implementation revision used for the run and record the resulting image IDs.

In the core file, set wazuh_workflow.endpoint_id, wazuh_workflow.rule_id and wazuh_workflow.workflow_id to the reviewed match. Configure wazuh_marker with manager_origin, observer_origin, manager_ca, observer_ca and token_file. Both origins are HTTPS origins without paths. CA fields and token_file are local paths. Use a current, scoped manager JWT in a private owned file with mode 0600. dispatch_enabled defaults to false; set it true only under the live grant. Mode, endpoint mapping, private CA fingerprints and provider version must remain consistent through a trial. Scope the analyst, approver and executor to the endpoint, test_marker and marker:rf08 in both credentials and resource_allowlist. Only the human approver may decide. The source account retains its original source-only scope.

## Run and recover

1. Record UTC time, tested revisions and clean endpoint state. Enroll the authorized VM, confirm its binding, generate the approved benign event, and retain the native alert and sender receipt privately. An exact retry must retain the original case ID.
2. As the scoped analyst, POST /v1/incidents/{case}/wazuh/workflow. Store the returned run_id. POST /v1/incidents/{case}/shuffle/reconcile with that run_id until both the authenticated callback and the original native execution confirm success. A completed graph prepares one proposal with the run UUID. A lost start response uses this same lookup. An unresolved or rejected start needs investigation.
3. POST /v1/incidents/{case}/wazuh/readback before deciding. Require stage baseline and observation absent. On the denial case, reject the proposal using the human credential and the actions/{run}/reject route under /v1. Confirm that dispatch refuses and readback records denied/absent. Export the case report and audit.
4. Use a fresh benign event and case for approval. POST /v1/actions/{run}/approve as the human with expires_at within the original proposal window. POST /v1/actions/{run}/execute as the scoped executor with provider set to wazuh-marker. The provider first reads the target and requires absence, persists the send reservation, then sends the fixed command to that agent. The report shows attempt time, actual acknowledgement when received and independent verification time. An absent, mismatched or inaccessible observation cannot establish success.
5. After lost acknowledgement use POST /v1/actions/{run}/reconcile with the same provider. Recovery can verify the marker and leave acknowledgement unknown. Repeated execute cannot send again. Preserve the database across restart.
6. Apply the authorized restore or remove the owned marker under the administrator's procedure. POST /v1/incidents/{case}/wazuh/readback again. Require restoration/absent following the original verified effect. If the observer is torn down with the VM, capture this read before dismantling it or preserve separately reviewed snapshot proof. Capture independent teardown, ownership and remaining-resource evidence. The marker read covers the file only.
7. Export /v1/incidents/{case}/report and retain the protected receipts. Record actual native alert and Shuffle correlation, source revision, workflow hash, platform, UTC timestamps, denied and approved outcomes, actual acknowledgement state, readback and cleanup in the ledger. Windows requires a separate receiver and native qualification if selected.

## Coordinated execution window

The core API receives alerts, human decisions and callbacks. On the same private host, the following process can drive the workflow and approved response during an authorized window. Use the same database, private configuration, implementation revision and reviewed provider inputs as the core. Supply two separate private, mode-0600 credential files for the nonhuman analyst and executor. Keep the human approver credential separate. Run a single driver for the selected lab.

```sh
uv run --locked --offline python -m responseforge.integrations.wazuh.worker \
  --config "$RF_LAB_CONFIG" --analyst-token-file "$RF_ANALYST_TOKEN_FILE" \
  --executor-token-file "$RF_EXECUTOR_TOKEN_FILE" --window-seconds 300
```

The process scans scoped cases every five seconds, advances matching committed work, and prints counts by state. The required window accepts 1 through 3,600 seconds. Use a fresh case and choose a duration within the administrator grant. An interrupted run can be resumed inside that window using the same database. Existing reservations use observation-only reconciliation. Awaiting approval, dry-run and uncertain outcomes remain visible. A zero exit denotes a completed scan window. Use the report, independent readback and teardown evidence to assess the live gate. The operator performs the denial and restoration reads in the procedure above.
