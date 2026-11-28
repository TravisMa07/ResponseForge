# RF-07F Windows installer signature

The Windows bundle has three entry points. Run `Install.ps1` to inspect its manifest and material in dry-run mode. Run `Install.ps1 -VerifyOnly` on Windows x64 with the pinned MSI in the bundle to verify its SHA-512, Windows trust status, and exact configured signer subject and thumbprint. A passing signature check returns `signature_verified` and leaves the package available for inspection. Installation requires separate authorization and an explicit matching target.

## Native qualification

The opt-in Windows workflow uses a disposable x64 runner, checks out the exact PR head, and runs the package script against synthetic fixture material. The 4.14.9 predecessor establishes the publisher expectation independently of the 4.14.10 candidate. Its SHA-256 is pinned by the [Microsoft winget manifest](https://github.com/microsoft/winget-pkgs/blob/bca5088d73f25f53640d367ce499d8be130ee07c/manifests/w/Wazuh/WazuhAgent/4.14.9/Wazuh.WazuhAgent.installer.yaml). The candidate uses the SHA-512 pinned in the Windows bundle. The operator selects the expected signer separately for a real installation.

The workflow runs on the `rf07-windows-trust` label event. It fetches both packages for inspection and keeps them on the disposable runner. The ordinary offline suite exercises package generation and refusal paths. ACL hardening during installation, enrollment, service startup and live Windows behavior require separate endpoint qualification. [Independent expectations](expectations/rf-07f.md)
