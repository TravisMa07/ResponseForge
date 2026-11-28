# RF-07E captured Windows alert contract

Issue #7 requires a captured alert through the Wazuh intake contract. Use the single benign Windows Application event 100, provider E2ETest, rule 60602 at level 9 from the upstream 4.14.10-rc1 release test. The QA engineer describes the Windows 11 agent, its configured identity, event generation and the attached manager output. [Wazuh release QA](https://github.com/wazuh/wazuh/issues/40614#issuecomment-6363962946)

## Expected observations

The attachment is 90,858 bytes with SHA-256 `c304f93ea2d56b4bd8d7b01647b20adf2674c7c9fe6dfdafa5db90070181bfa5`. The exact JSON bytes at line 20, excluding its LF delimiter, have length 974 and SHA-256 `27e51dff4cca0686758dabb026a28fa08d93b5df2d51d5bf9d0d340f499e9107`. Select only that record after validating the complete input. Configure the private agent binding independently from the QA narrative. Reject a mismatched capture or binding before intake.

Use the authenticated native route in process with fresh private SQLite state and generated source credentials. Check an unauthenticated rejection, incorrect configured hostname rejection, successful first intake, replay after reopening state and conflict on different delivery bytes with the same native identity. Verify one persisted case, exact received bytes, mapped time, medium severity, source and endpoint. The public projection contains only hashes and contract outcomes. No action provider is configured. The external capture supports release-candidate payload compatibility. Local manager deployment, native endpoint enrollment and RF-08 remain separate.

The attachment has no verified redistribution grant. Obtain it separately for private inspection. Keep raw input, names, native identifiers, tokens, outbox and SQLite state out of Git. Default CI uses original synthetic data and downloads nothing.

## Repeat locally

Save the [QA attachment](https://github.com/user-attachments/files/33869748/e2e-40614-windows-ootb-win11-alerts.json) in a private directory, owner-readable only. In the same directory create a mode-0600 `binding.json` object with string fields `hostname` and `agent_id`. Use the “Agent node” and “Alerts of agent” entries in the linked QA narrative. The verifier compares their joint digest with the independent expectation before constructing the allowlist. Supply a new output directory name under a private parent.

```sh
uv run --locked --offline python tools/wazuh-capture/qualify.py \
  --capture .local/qa/source.json --binding .local/qa/binding.json \
  --output .local/qa/verified
```

The test uses generated credentials, the application’s FastAPI route in-process and a private SQLite database. The result file contains aggregate outcomes. The raw attachment and database belong in private storage.
