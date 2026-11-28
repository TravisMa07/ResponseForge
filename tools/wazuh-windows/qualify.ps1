# Opt-in native release-QA fixture. Run from pwsh on a disposable Windows x64 runner.
# The candidate is always data. The only executable child is Windows PowerShell.
#requires -Version 7.2
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
if (-not $IsWindows -or [Runtime.InteropServices.RuntimeInformation]::OSArchitecture -ne 'X64') {
    throw 'RF-07F requires native Windows x64'
}

$baselineName = 'wazuh-agent-4.14.9-1.msi'
$candidateName = 'wazuh-agent-4.14.10-1.msi'
$origin = 'https://packages.wazuh.com/4.x/windows/'
# Microsoft winget-pkgs bca5088d73f25f53640d367ce499d8be130ee07c, Wazuh.WazuhAgent 4.14.9.
$baselineHash = 'e3f18109d36c98c2f861f210fc6661226d99251b79321c5d7ff27821b906ea49'
$candidateHash = '54f83c01dd35573d8501eab553ebdd72ad4de75383636efb25f01e782521e83281065f8075a369239c13a5a5e3f3599a754eb3204ff56cfce2b2afd9ae911152'
$repo = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$revision = git -C $repo rev-parse HEAD
if ($LASTEXITCODE -ne 0 -or $revision -cnotmatch '^[0-9a-f]{40}$') { throw 'Unknown source revision' }
$templatePath = Join-Path $repo 'src/responseforge/integrations/wazuh/Install.ps1'
$template = [IO.File]::ReadAllText($templatePath).Replace("`r`n", "`n")
if ([regex]::Matches($template, '__MANIFEST_SHA256__').Count -ne 1) { throw 'Unknown script template' }
$utf8 = [Text.UTF8Encoding]::new($false)
$child = Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell/v1.0/powershell.exe'

function Save-PinnedMsi($Name, $Path, $Algorithm, $Expected) {
    $handler = [Net.Http.HttpClientHandler]::new()
    $handler.AllowAutoRedirect = $false
    $client = [Net.Http.HttpClient]::new($handler)
    $deadline = [Threading.CancellationTokenSource]::new([TimeSpan]::FromSeconds(90))
    try {
        $response = $client.GetAsync($origin + $Name, [Net.Http.HttpCompletionOption]::ResponseHeadersRead,
            $deadline.Token).GetAwaiter().GetResult()
        try {
            if ([int]$response.StatusCode -ne 200) { throw "Download refused: $Name HTTP $([int]$response.StatusCode)" }
            $limit = 16MB
            if ($response.Content.Headers.ContentLength -gt $limit) { throw 'MSI exceeds fixture size limit' }
            $source = $response.Content.ReadAsStream()
            $dest = [IO.File]::Open($Path, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
            try {
                $buffer = [byte[]]::new(65536)
                while (($count = $source.ReadAsync($buffer, 0, $buffer.Length, $deadline.Token).GetAwaiter().GetResult()) -gt 0) {
                    if ($dest.Length + $count -gt $limit) { throw 'MSI exceeds fixture size limit' }
                    $dest.Write($buffer, 0, $count)
                }
            } finally { $dest.Dispose(); $source.Dispose() }
        } finally { $response.Dispose() }
    } finally { $deadline.Dispose(); $client.Dispose() }
    if ((Get-FileHash -LiteralPath $Path -Algorithm $Algorithm).Hash -ine $Expected) {
        throw "Pinned $Name digest mismatch"
    }
}

function Write-BoundFixture($Subject, $Thumbprint) {
    $material = [ordered]@{}
    foreach ($name in 'root-ca.pem', 'agent-cert.pem', 'agent-key.pem') {
        $path = Join-Path $bundle $name
        [IO.File]::WriteAllText($path, "Inert RF-07F fixture bytes for $name", $utf8)
        $material[$name] = (Get-FileHash -LiteralPath $path).Hash.ToLowerInvariant()
    }
    $manifest = [ordered]@{
        schema_version = '1.0'; bundle_version = 'rf07b-windows-v1'
        target_machine = 'RF07-QA-FIXTURE'; agent_name = 'fixture'; manager_host = 'fixture.invalid'
        signer_subject = $Subject; signer_thumbprint = $Thumbprint
        artifact = @{ filename = $candidateName; url = $origin + $candidateName; sha512 = $candidateHash }
        material = $material; verified_live = $false; enrolled = $false; windows_runtime_qualified = $false
    }
    $path = Join-Path $bundle 'bundle.json'
    [IO.File]::WriteAllText($path, ($manifest | ConvertTo-Json -Depth 4), $utf8)
    $digest = (Get-FileHash -LiteralPath $path).Hash.ToLowerInvariant()
    [IO.File]::WriteAllText((Join-Path $bundle 'Install.ps1'), $template.Replace('__MANIFEST_SHA256__', $digest), $utf8)
}

function Get-BundleState {
    $state = [ordered]@{ directory_acl = (Get-Acl -LiteralPath $bundle).Sddl }
    foreach ($item in Get-ChildItem -LiteralPath $bundle -Force | Sort-Object Name) {
        $state[$item.Name] = @((Get-FileHash -LiteralPath $item.FullName).Hash, (Get-Acl -LiteralPath $item.FullName).Sddl)
    }
    return ($state | ConvertTo-Json -Depth 3 -Compress)
}

function Invoke-Case($Name, [string[]]$Flags, $ExpectedStatus) {
    $before = Get-BundleState
    $messages = @(& $child -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $bundle 'Install.ps1') @Flags 2>&1)
    $code = $LASTEXITCODE
    if ((Get-BundleState) -cne $before) { throw "$Name changed bundle files or ACLs" }
    if ($ExpectedStatus) {
        if ($code -ne 0) { throw "$Name unexpectedly exited $code" }
        $result = ($messages -join "`n") | ConvertFrom-Json
        if ($result.status -cne $ExpectedStatus -or $result.installed -isnot [bool] -or $result.installed -or
            $result.enrolled -isnot [bool] -or $result.enrolled -or $result.verified_live -isnot [bool] -or $result.verified_live) {
            throw "$Name reported an unexpected result"
        }
    } elseif ($code -ne 2 -or ($messages -join "`n") -match '"status"') {
        throw "$Name failed to refuse safely (exit $code)"
    }
    $observations.Add([ordered]@{ case = $Name; exit = $code; expected_status = $ExpectedStatus; unchanged_bundle = $true })
}

$root = Join-Path ([IO.Path]::GetTempPath()) ('rf07f-' + [guid]::NewGuid().ToString('N'))
$bundle = Join-Path $root 'bundle'
$observations = [Collections.Generic.List[object]]::new()
$null = New-Item -ItemType Directory -Path $root
try {
    $null = New-Item -ItemType Directory -Path $bundle
    $baseline = Join-Path $root $baselineName
    $candidate = Join-Path $root $candidateName
    Save-PinnedMsi $baselineName $baseline 'SHA256' $baselineHash
    Save-PinnedMsi $candidateName $candidate 'SHA512' $candidateHash
    $reference = Get-AuthenticodeSignature -LiteralPath $baseline
    $actual = Get-AuthenticodeSignature -LiteralPath $candidate
    foreach ($pair in @(@($baselineName, $reference), @($candidateName, $actual))) {
        $s = $pair[1]
        Write-Output (@{ artifact = $pair[0]; native_status = [string]$s.Status } | ConvertTo-Json -Compress)
        if ($s.Status -ne 'Valid' -or $null -eq $s.SignerCertificate) { throw "Native signer unavailable for $($pair[0])" }
    }
    # Release-QA pin from AGENT_AUTH.EXE's distinct signed PE message in the
    # separately attested Tranquil IT distribution. See the reference procedure.
    $expected = @{
        Subject = 'CN="Wazuh, Inc", O="Wazuh, Inc", L=Campbell, S=California, C=US'
        Thumbprint = 'BC2AEA7A07F090E5A430DD7E2267BC58EB5BD094'
    }
    if ($actual.SignerCertificate.Subject -cne $expected.Subject -or $actual.SignerCertificate.Thumbprint -cne $expected.Thumbprint) {
        throw 'Native signer differs from the independently reviewed release reference'
    }
    Write-BoundFixture $expected.Subject $expected.Thumbprint
    Invoke-Case 'default_without_msi' @() 'dry_run'
    Invoke-Case 'missing_msi' @('-VerifyOnly') $null
    $bundledMsi = Join-Path $bundle $candidateName
    Copy-Item -LiteralPath $candidate -Destination $bundledMsi
    Write-BoundFixture $reference.SignerCertificate.Subject $reference.SignerCertificate.Thumbprint
    Invoke-Case 'rotated_predecessor_pin' @('-VerifyOnly') $null
    Write-BoundFixture $expected.Subject $expected.Thumbprint
    Invoke-Case 'conflicting_modes' @('-VerifyOnly', '-Install') $null
    Invoke-Case 'valid_signature' @('-VerifyOnly') 'signature_verified'
    [IO.File]::WriteAllText((Join-Path $bundle 'install-receipt.json'), '{"fixture_observation":true}', $utf8)
    Invoke-Case 'existing_receipt' @('-VerifyOnly') 'signature_verified'
    Write-BoundFixture ($expected.Subject + '-different') $expected.Thumbprint
    Invoke-Case 'wrong_subject' @('-VerifyOnly') $null
    $wrongThumb = if ($expected.Thumbprint[0] -ceq '0') { '1' } else { '0' }
    Write-BoundFixture $expected.Subject ($wrongThumb + $expected.Thumbprint.Substring(1))
    Invoke-Case 'wrong_thumbprint' @('-VerifyOnly') $null
    Write-BoundFixture $expected.Subject $expected.Thumbprint
    [IO.File]::AppendAllText((Join-Path $bundle 'agent-cert.pem'), 'altered', $utf8)
    Invoke-Case 'changed_material' @('-VerifyOnly') $null
    Write-BoundFixture $expected.Subject $expected.Thumbprint
    [IO.File]::AppendAllText((Join-Path $bundle 'bundle.json'), ' ', $utf8)
    Invoke-Case 'changed_manifest' @('-VerifyOnly') $null
    Write-BoundFixture $expected.Subject $expected.Thumbprint
    [IO.File]::AppendAllText($bundledMsi, 'altered', $utf8)
    Invoke-Case 'changed_msi' @('-VerifyOnly') $null
    Copy-Item -LiteralPath $candidate -Destination $bundledMsi -Force
    Invoke-Case 'restored_candidate' @('-VerifyOnly') 'signature_verified'
    [ordered]@{
        revision = $revision; windows = [Environment]::OSVersion.VersionString
        architecture = [string][Runtime.InteropServices.RuntimeInformation]::OSArchitecture
        fixture_powershell = $PSVersionTable.PSVersion.ToString()
        entrypoint_powershell = (& $child -NoProfile -NonInteractive -Command '$PSVersionTable.PSVersion.ToString()')
        baseline_sha256 = $baselineHash; candidate_sha512 = $candidateHash
        baseline_native_status = [string]$reference.Status; candidate_native_status = [string]$actual.Status
        expected_subject = $expected.Subject; expected_thumbprint = $expected.Thumbprint
        candidate_subject = $actual.SignerCertificate.Subject; candidate_thumbprint = $actual.SignerCertificate.Thumbprint
        script_sha256 = (Get-FileHash -LiteralPath (Join-Path $bundle 'Install.ps1')).Hash.ToLowerInvariant()
        cases = $observations; installed = $false; enrolled = $false; verified_live = $false
    } | ConvertTo-Json -Depth 5 -Compress
} finally { Remove-Item -LiteralPath $root -Recurse -Force }
