# RF-07F independent Windows signature expectations

Frozen against RF-07E at `5bae08ee1884e4e16ed27e83c09e9c97667b23ce` before changing the generated installer.

| Invocation or condition | Expected observation |
| --- | --- |
| Default invocation, valid bundle, MSI absent | Existing dry-run JSON, success and identical bundle files. |
| Both `-VerifyOnly` and `-Install` | Refuse the conflicting modes before processing the bundle or running a command that changes state. |
| Verification on a non-Windows or unsupported architecture | Fail closed without reporting a valid signature. |
| Eligible Windows x64, valid package, pinned bytes, native Valid status and exact expected subject and thumbprint | Read-only verification succeeds. The report identifies signature verification and keeps installed, enrolled and verified-live false. |
| Missing, corrupt or wrong MSI | Refuse before reporting signature success. |
| Wrong expected subject or thumbprint, missing signer, or non-Valid native trust | Refuse even when other identity inputs pass. |
| Altered manifest or bound material | Refuse verification. An intact independent retry can succeed. |
| Existing receipt, unmatched machine identity or lack of elevation | These install-only conditions never authorize a mutation or impede signature-only verification. Preserve the receipt. |
| Every verification outcome | Identical input bytes and ACLs afterwards, no new receipt, installer invocation, enrollment or service action. Hashing and Authenticode use the same read-locked MSI. |
| Installation | Preserve existing authorization, target, lock and reservation gates. |

The native experiment uses a separate, independently hash-pinned package to establish the expected publisher. Only the candidate is passed to the generated script. Synthetic material, offline refusal tests and platform emulation cannot establish the native candidate's trust status.

After the predecessor certificate failed its native comparison, the release-specific oracle uses a separately signed PE from the independently distributed WAPT snapshot. Freeze its exact subject and thumbprint before the second Windows trial. Keep the original predecessor as a real wrong-leaf refusal. The production trust requirements are unchanged. [Release-reference procedure](../rf-07f-windows-trust.md)
