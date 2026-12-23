<#
.SYNOPSIS
Defender scans requested for the IOC sweep.

.DESCRIPTION
A scan can quarantine or delete files. It runs only when the operator asked for it in Remediate mode,
and only after the indicator rules have collected their evidence.
#>
function Find-MpCmdRun {
  $programFiles = [Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles)
  if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) { $programFiles = $env:BASELINEOPS_TEST_PROGRAM_FILES }
  if ([string]::IsNullOrWhiteSpace($programFiles)) { return $null }
  foreach ($relative in @('Windows Defender\MpCmdRun.exe', 'Microsoft Defender\MpCmdRun.exe')) {
    $candidate = Join-Path $programFiles $relative
    if (Test-Path -LiteralPath $candidate -PathType Leaf) { return $candidate }
  }
  return $null
}

function Add-IocScanSkipped {
  param([string]$Reason)
  $script:IocRun.Proof.Scan.Result = "skipped: $Reason"
  [void](Add-Finding -FindingList $script:IocRun.Findings -Code 'IOC-ScanNotRun' -Severity 'Medium' -Message "The requested Defender scan did not run: $Reason")
}

function Test-IocNativeEvidenceIncomplete { param($Native); return ($null -eq $Native -or $Native.TimedOut -or $Native.OutputTruncated -or $Native.StderrTruncated) }

function Add-IocDefenderResult {
  param($Native, [string]$Mp, [string]$EffectiveScanType, [string]$CustomScanPath)
  $extra = @{ MpCmdRun = $Mp; ScanType = $EffectiveScanType }
  if ($CustomScanPath) { $extra.CustomScanPath = $CustomScanPath }
  if (Test-IocNativeEvidenceIncomplete $Native) {
    [void](Add-Finding -FindingList $script:IocRun.Findings -Code 'IOC-DefenderError' -Severity 'Medium' -Message 'Defender scan timed out or produced truncated output.' -Extra $extra)
    return 'incomplete native evidence'
  }
  if ($Native.ExitCode -eq 2) { $script:IocRun.FoundAny = $true; [void](Add-Finding -FindingList $script:IocRun.Findings -Code 'IOC-DefenderDetection' -Severity 'High' -Message 'Defender scan reported threat(s) detected (MpCmdRun exit 2).' -Extra $extra) }
  elseif ($Native.ExitCode -ne 0) { $script:IocRun.Ok = $false; $extra.ExitCode = $Native.ExitCode; [void](Add-Finding -FindingList $script:IocRun.Findings -Code 'IOC-DefenderError' -Severity 'Medium' -Message ("Defender scan exited with unexpected code {0}." -f $Native.ExitCode) -Extra $extra) }
  return "exit:$($Native.ExitCode)"
}

function Get-IocValidCustomScanPaths {
  $expanded = [Collections.Generic.List[string]]::new()
  foreach ($candidate in $CustomScanPaths) {
    $path = Expand-Env $candidate
    if ($path -and (Test-Path -LiteralPath $path)) { $expanded.Add($path) }
  }
  return $expanded.ToArray()
}

function Get-IocScanTargets {
  if ($ScanType -ne 'None') {
    $number = if ($ScanType -eq 'Quick') { '1' } else { '2' }
    $timeout = if ($ScanType -eq 'Quick') { 3600 } else { 14400 }
    return [pscustomobject]@{ Name = "$ScanType scan"; Type = $ScanType; Path = ''; Timeout = $timeout; Arguments = @('-Scan', '-ScanType', $number) }
  }
  foreach ($path in Get-IocValidCustomScanPaths) {
    [pscustomobject]@{ Name = $path; Type = 'Custom'; Path = $path; Timeout = 3600; Arguments = @('-Scan', '-ScanType', '3', '-File', $path) }
  }
}

function Invoke-IocScanTarget {
  param([string]$Mp, $Target)
  if (-not $script:IocRun.PublicCmdlet.ShouldProcess($Target.Name, 'Start a Defender scan, which can quarantine or delete files')) {
    Add-IocScanSkipped -Reason "$($Target.Name) was not approved."
    return
  }
  $native = Invoke-NativeCommand -Command $mp -Arguments $Target.Arguments -CaptureOutput -Quiet -TimeoutSeconds $Target.Timeout -MaxOutputBytes 1048576
  $status = Add-IocDefenderResult -Native $native -Mp $Mp -EffectiveScanType $Target.Type -CustomScanPath $Target.Path
  $script:IocRun.Proof.Scan.Result = if ($Target.Path) { "custom:$($Target.Path) $status" } else { $status }
}

function Invoke-IocRequestedScan {
  if (-not $script:IocRemediate) { Add-IocScanSkipped -Reason 'Audit mode starts no scan, because a scan can quarantine or delete files. Use -Mode Remediate.'; return }
  $mp = Find-MpCmdRun
  $script:IocRun.Proof.Scan.MpCmdRun = $mp
  if (-not $mp) { Add-IocScanSkipped -Reason 'MpCmdRun.exe was not found.'; return }
  $targets = @(Get-IocScanTargets)
  if ($targets.Count -eq 0) { Add-IocScanSkipped -Reason 'none of the CustomScanPaths exists.'; return }
  foreach ($target in $targets) { Invoke-IocScanTarget -Mp $mp -Target $target }
}

function Invoke-IocDefenderScan {
  if ($ScanType -eq 'None' -and -not $CustomScanPaths) { $script:IocRun.Proof.Scan.Result = 'not-requested'; return }
  try { Invoke-IocRequestedScan }
  catch { $script:IocRun.Proof.Scan.Result = 'failed'; $script:IocRun.Proof.Errors.Add("Defender scan failed: $($_.Exception.Message)"); $script:IocRun.Ok = $false }
}
