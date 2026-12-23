#requires -version 5.1
<#
.SYNOPSIS
  Sweeps the local Windows host for IOC indicators, optional Defender scans, and optional evidence collection.
.DESCRIPTION
  Loads an IOC catalog from -CatalogPath or from ConfigPath -> IOC.CatalogPath (local drive). Without one no indicator is configured and the result is WARN. A catalog that was given but cannot be used gives FAIL.
  File and glob rules need a full path on a local drive. Checks files, file globs, registry values, services, scheduled tasks, processes, remote IPs, and DNS cache domains. Audit changes nothing on the machine. Remediate mode applies catalog-requested containment (stop or disable services, disable tasks, remove registry values after saving them) and starts a Defender scan if one is asked for.
.PARAMETER CatalogPath
  Path to an IOC catalog JSON file.
.PARAMETER ConfigPath
  Configuration JSON that can provide IOC.CatalogPath.
.PARAMETER ScanType
  Defender scan type: Full, Quick, or None (default). A scan runs only with -Mode Remediate, after the indicator checks, and can quarantine or delete files. In Audit it gives a finding instead.
.PARAMETER CustomScanPaths
  Defender custom scan paths used when ScanType is None. Like other scans they run only with -Mode Remediate.
.PARAMETER CollectEvidence
  Copy matched files and export matched registry keys into
  %ProgramData%\BaselineOpsForWindows\Evidence\IOC-Sweep. The proof file is written there too.
  Catalog EvidenceDir and Proof.OutFile values are ignored.
.PARAMETER Strict
  Report FAIL instead of WARN for any open finding.
.PARAMETER PassThru
  Emit the final proof object to the success pipeline.
.PARAMETER Mode
  Audit reports only; Remediate applies catalog-requested containment.
.PARAMETER OutputFormat
  Output format: Console, Json, Csv, or None.
.PARAMETER OutputPath
  File path for Json/Csv output.
.PARAMETER Quiet
  Suppress console output.
.PARAMETER NoColor
  Disable colored output.
.OUTPUTS
  By default, none. With -PassThru, emits the structured proof object.
.NOTES
  Process exit codes: 0 = OK, 2 = WARN, 1 = FAIL. Indicator matches and failed reads give FAIL. Evidence collection failures are recorded in Proof.Errors.
.EXAMPLE
  .\11-IOC-Sweep-Defender.ps1
.EXAMPLE
  .\11-IOC-Sweep-Defender.ps1 -CatalogPath $CatalogPath -CollectEvidence
.EXAMPLE
  .\11-IOC-Sweep-Defender.ps1 -CatalogPath $CatalogPath -Mode Remediate -ScanType Quick
.EXAMPLE
  .\11-IOC-Sweep-Defender.ps1 -CatalogPath $CatalogPath -Mode Remediate -CustomScanPaths "C:\Temp","C:\Users\Public" -CollectEvidence
.EXAMPLE
  .\11-IOC-Sweep-Defender.ps1 -Mode Remediate -Strict
.EXAMPLE
  $proof = .\11-IOC-Sweep-Defender.ps1 -PassThru
  $proof.Findings.Files | Where-Object { $_.Signed -eq $false } | ConvertTo-Json -Depth 5
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
  [string]$CatalogPath,
  [switch]$CollectEvidence,
  [ValidateSet('Quick','Full','None')] [string]$ScanType = 'None',
  [string[]]$CustomScanPaths,
  [switch]$Strict,
  [string]$ConfigPath,
  [switch]$PassThru,
  [ValidateSet('Audit','Remediate')][string]$Mode = 'Audit',
  [ValidateSet('Console','Json','Csv','None')][string]$OutputFormat = 'Console',
  [string]$OutputPath,
  [switch]$Quiet,
  [switch]$NoColor
)
function Get-IocUnsupportedSummary {
  param([string]$Mode)
  $summary = [pscustomobject]@{
    ComputerName = $env:COMPUTERNAME
    Timestamp    = Get-Date
    Mode         = $Mode
    Supported    = $false
    Notes        = @('Skipped: this script is only supported on Windows hosts.')
  }
  return $summary
}

. (Join-Path $PSScriptRoot '_lib/Bootstrap.ps1')
Import-Module (Join-Path $script:LibPath 'Common.psm1') -Force -DisableNameChecking
Import-Module (Join-Path $script:LibPath 'Output.psm1') -Force
Import-Module (Join-Path $script:LibPath 'EventLog.psm1') -Force
Import-Module (Join-Path $script:LibPath 'Results.psm1') -Force
Import-Module (Join-Path $script:LibPath 'Evidence.psm1') -Force
Import-Module (Join-Path $script:LibPath 'External.psm1') -Force -DisableNameChecking
Import-Module (Join-Path $script:LibPath 'JsonCatalog.psm1') -Force
Import-Module (Join-Path $script:LibPath Serialization.psm1) -Force
Import-Module (Join-Path $script:LibPath 'Validation.psm1') -Force
$script:__V2Context = Initialize-V2Context -ScriptName '11-IOC-Sweep-Defender.ps1' -BoundParameters $PSBoundParameters `
  -Values @{ Mode = $Mode; ConfigPath = $ConfigPath; OutputFormat = $OutputFormat; OutputPath = $OutputPath; PassThru = $PassThru; Strict = $Strict; Quiet = $Quiet; NoColor = $NoColor; DeriveRemediate = $true }
if ($script:__V2Context.Quiet) { $InformationPreference = 'SilentlyContinue'; $VerbosePreference = 'SilentlyContinue' }
$script:NoColor = [bool]$script:__V2Context.NoColor
$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') {
  $summary = Get-IocUnsupportedSummary -Mode $Mode
  $unsupportedResult = if ($Strict) { 'FAIL' } else { 'WARN' }
  $result = Get-V2ResultObject -ScriptName '11-IOC-Sweep-Defender.ps1' -Mode $Mode -Result $unsupportedResult -Findings @() -Summary $summary -Metadata @{ UnsupportedHost = $true }
  Write-ResultObject -ResultObject $result -OutputFormat $OutputFormat -OutputPath $OutputPath
  if ($PassThru) { $result }
  exit (Get-V2ExitCode -Result $unsupportedResult)
}

. (Join-Path $PSScriptRoot 'internal/11-IOC-Sweep-Defender.helpers.ps1')
Initialize-IocRuntimeContext


Set-StrictMode -Version Latest
# -----------------------------
# Sweep orchestration and terminal v2 contract
# -----------------------------
$script:IocRun = New-IocRunState -PublicCmdlet $PSCmdlet
$null = Ensure-EventSource -Source 'IOC-Sweep-Defender' -Mode $Mode -WhatIf:$WhatIfPreference
Invoke-IocSweep
$resultToken = $script:IocRun.Token
$v2Result = Get-V2ResultObject -ScriptName '11-IOC-Sweep-Defender.ps1' -Mode $Mode -Result $resultToken -Findings $script:IocRun.Findings.ToArray() -Summary $script:IocRun.Proof -Metadata @{}
Write-ResultObject -ResultObject $v2Result -OutputFormat $OutputFormat -OutputPath $OutputPath
if ($PassThru) { $v2Result }
exit (Get-V2ExitCode -Result $resultToken)
