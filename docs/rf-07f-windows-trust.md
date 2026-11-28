# RF-07F Windows installer signature

The Windows bundle has three entry points. Run `Install.ps1` to inspect its manifest and material in dry-run mode. Run `Install.ps1 -VerifyOnly` on Windows x64 with the pinned MSI in the bundle to verify its SHA-512, Windows trust status, and exact configured signer subject and thumbprint. A passing signature check returns `signature_verified` and leaves the package available for inspection. Installation requires separate authorization and an explicit matching target.

## Native qualification

The opt-in Windows workflow uses a disposable x64 runner, checks out the exact PR head, and runs the package script against synthetic fixture material. The 4.14.9 predecessor supplies a real rotated-pin refusal case. Its SHA-256 is pinned by the [Microsoft winget manifest](https://github.com/microsoft/winget-pkgs/blob/bca5088d73f25f53640d367ce499d8be130ee07c/manifests/w/Wazuh/WazuhAgent/4.14.9/Wazuh.WazuhAgent.installer.yaml). The candidate uses the SHA-512 pinned in the Windows bundle. The operator selects the expected signer separately for a real installation.

The workflow runs on the `rf07-windows-trust` label event. It fetches both packages for inspection and keeps them on the disposable runner. The ordinary offline suite exercises package generation and refusal paths. ACL hardening during installation, enrollment, service startup and live Windows behavior require separate endpoint qualification. [Independent expectations](expectations/rf-07f.md)

## Release reference after certificate rotation

The first Windows trial reported Valid for both releases but refused the predecessor certificate. The release reference for the second trial comes from the distinct Authenticode message of `AGENT_AUTH.EXE`, delivered inside Tranquil IT’s signed November 11 WAPT archive. This is a separate signed executable in the same upstream release distribution. Its embedded signer is observed without reading the outer MSI’s Authenticode record. This reference is specific to release QA. [Independent distributor’s manifest](https://wapt.tranquil.it/store/en/details/tis-wazuh-agent_4.14.10-3_windows_PROD.wapt) · [Microsoft winget release digest](https://github.com/microsoft/winget-pkgs/blob/e09d2f622b013e200ecd44fea1bcfbdb44c79d9f/manifests/w/Wazuh/WazuhAgent/4.14.10/Wazuh.WazuhAgent.installer.yaml)

1. Verify the read-only WAPT archive SHA-256 `29cb65b83562608d94cdf61140e9664c3a1705ba16bfed5e6b79074a46308b7c`. Verify the distributor certificate’s SHA-256 thumbprint `8c5127a75392be9cc9afd0dbae1222a673072c308c14d88ab246e23832e8c6bb` against the catalog. Verify the RSA SHA-256 signature over the raw manifest using that certificate and the base64-decoded detached signature.
2. Confirm the inner MSI SHA-256 against both the signed manifest and winget. Read its OLE cabinet stream as data. Extract only the PE member `AGENT_AUTH.EXE` and verify SHA-256 `43290bb6ec65de044bdc7d7ce60e6abd2c5a68e46ebdf429bfa78010974eed7b`.
3. In the PE security directory, select the Authenticode SignerInfo certificate by issuer and serial number. The certificate yields the exact subject `CN="Wazuh, Inc", O="Wazuh, Inc", L=Campbell, S=California, C=US` and thumbprint `BC2AEA7A07F090E5A430DD7E2267BC58EB5BD094`. The native fixture freezes these values before inspecting the vendor-hosted candidate. It also retains the older certificate as a negative control.
