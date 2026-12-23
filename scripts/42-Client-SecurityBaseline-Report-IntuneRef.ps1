#requires -version 5.1
<#
.SYNOPSIS
Lightweight client "Security Baseline" report (read-only).

.DESCRIPTION
- A value that differs from the reference, and a source that could not be read, are findings (WARN, FAIL with -Strict).
- A reference file that was given and cannot be used makes the run FAIL.
- Pipeline output: ONLY structured objects.
- Console output: formatting via Write-UiLine / Write-Information only.
- Optional JSON reference for expected values; without one the values are only reported.

.PARAMETER ExportPath
Optional CSV export:
- <ExportPath> (summary)
- <basename>_sections.csv (rows)

.PARAMETER ReferenceJsonPath
Optional JSON reference file path supplied with $ReferenceJsonPath.

.PARAMETER NoConsoleSummary
Disable the human-readable summary block at the end.

.PARAMETER Quiet
Suppress informational console output (still returns objects).


.PARAMETER Mode
  Accepted for the common interface. The script has no remediation; Remediate adds a finding and audits.

.PARAMETER ConfigPath
  Not read by this script; a given path is reported as a finding.

.PARAMETER OutputFormat
  Output format: Console, Json, Csv, or None.

.PARAMETER OutputPath
  File path for Json/Csv output.

.PARAMETER PassThru
  Emit structured v2 result object to pipeline.

.PARAMETER Strict
  Treat warnings as failures.

.PARAMETER NoColor
  Disable colored output.

.OUTPUTS
- BaselineReport.Summary
- BaselineReport.Row
.EXAMPLE
  .\42-Client-SecurityBaseline-Report-IntuneRef.ps1

#>


[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
  [string]$ExportPath,
  [string]$ReferenceJsonPath,
  [switch]$NoConsoleSummary,
  [switch]$Quiet

,
  [ValidateSet('Audit','Remediate')][string]$Mode = 'Audit',
  [string]$ConfigPath,
  [ValidateSet('Console','Json','Csv','None')][string]$OutputFormat = 'Console',
  [string]$OutputPath,
  [switch]$PassThru,
  [switch]$Strict,
  [switch]$NoColor
)

. (Join-Path $PSScriptRoot '_lib/Bootstrap.ps1')
Import-Module (Join-Path $script:LibPath 'Output.psm1') -Force
Import-Module (Join-Path $script:LibPath 'Console.psm1') -Force
Import-Module (Join-Path $script:LibPath 'Registry.psm1') -Force -DisableNameChecking
Import-Module (Join-Path $script:LibPath 'Common.psm1') -Force -DisableNameChecking
Import-Module (Join-Path $script:LibPath 'Validation.psm1') -Force
Import-Module (Join-Path $script:LibPath Serialization.psm1) -Force
Import-Module (Join-Path $script:LibPath 'Results.psm1') -Force
Import-Module (Join-Path $script:LibPath 'JsonCatalog.psm1') -Force


$script:Quiet = [bool]$Quiet
$script:NoConsoleSummary = [bool]$NoConsoleSummary

Set-StrictMode -Version Latest
$script:__V2Context = Initialize-V2Context -ScriptName '42-Client-SecurityBaseline-Report-IntuneRef.ps1' -BoundParameters $PSBoundParameters `
  -Values @{ Mode = $Mode; ConfigPath = $ConfigPath; OutputFormat = $OutputFormat; OutputPath = $OutputPath; PassThru = $PassThru; Strict = $Strict; Quiet = $Quiet; NoColor = $NoColor; DeriveRemediate = $false }
if ($script:__V2Context.Quiet) { $InformationPreference = 'SilentlyContinue'; $VerbosePreference = 'SilentlyContinue' }
$script:NoColor = [bool]$script:__V2Context.NoColor
$ErrorActionPreference = 'Stop'

function Get-Capability42UnsupportedResult {
  $summary = [pscustomobject]@{
    ComputerName = $env:COMPUTERNAME
    Timestamp    = Get-Date
    Mode         = $Mode
    Supported    = $false
    Notes        = @('Skipped: this script is only supported on Windows hosts.')
  }
  $unsupportedResult = if ($Strict) { 'FAIL' } else { 'WARN' }
  Get-V2ResultObject -ScriptName '42-Client-SecurityBaseline-Report-IntuneRef.ps1' -Mode $Mode -Result $unsupportedResult -Findings @() -Summary $summary -Metadata @{ UnsupportedHost = $true }
}
if ($env:OS -ne 'Windows_NT') {
  $result = Get-Capability42UnsupportedResult
  Write-ResultObject -ResultObject $result -OutputFormat $OutputFormat -OutputPath $OutputPath
  if ($PassThru) { $result }
  $resultToken = $result.Result
  exit (Get-V2ExitCode -Result $resultToken)
}

. (Join-Path $PSScriptRoot 'internal/42-Client-SecurityBaseline-Report-IntuneRef.helpers.ps1')
. (Join-Path $PSScriptRoot 'internal/42-Client-SecurityBaseline-Report-IntuneRef.reference.ps1')
. (Join-Path $PSScriptRoot 'internal/42-Client-SecurityBaseline-Report-IntuneRef.sources.ps1')
. (Join-Path $PSScriptRoot 'internal/42-Client-SecurityBaseline-Report-IntuneRef.report.ps1')

function Invoke-Capability42Main {
  $script:Findings = Get-FindingsList
  if ($Mode -eq 'Remediate') {
    Add-Finding -FindingList $script:Findings -Code 'BASELINE-ModeDowngradeToAudit' -Severity 'Medium' -Message 'Remediate mode is not supported by this script; nothing was changed.'
  }
  if ($ConfigPath) {
    Add-Finding -FindingList $script:Findings -Code 'BASELINE-ConfigPathIgnored' -Severity 'Medium' -Message 'This report reads no configuration file; -ConfigPath was ignored.'
  }
  $refInfo = Read-BaselineReference -Path $ReferenceJsonPath
  if ($refInfo.Error) {
    Add-Finding -FindingList $script:Findings -Code 'BASELINE-ReferenceLoadFailed' -Severity 'High' -Message ("Requested reference JSON was not loaded: {0}" -f $refInfo.Error)
  }

  $rows = Get-ObjectList
  $status = @{
    DeviceGuard     = [ordered]@{ Attempted = $false; Succeeded = $null; Error = $null }
    FirewallProfile = [ordered]@{ Attempted = $false; Succeeded = $null; Error = $null }
  }
  Add-BaselineDeviceGuardRows -Rows $rows -Reference $refInfo.Reference
  Add-BaselineCimRow -Rows $rows -Status $status.DeviceGuard
  Add-BaselineRegistryRows -Rows $rows -Reference $refInfo.Reference
  Add-BaselineFirewallRows -Rows $rows -Reference $refInfo.Reference -Status $status.FirewallProfile
  Add-BaselineMismatchFindings -Rows $rows.ToArray()
  Add-BaselineSourceFindings -SourceStatus $status

  $summary = Get-BaselineSummary -Rows $rows.ToArray() -RefInfo $refInfo -SourceStatus $status -ReferencePath $ReferenceJsonPath
  if ($ExportPath) { Export-BaselineReport -Summary $summary -Rows $rows.ToArray() -Path $ExportPath }
  if (-not $script:Quiet -and -not $script:NoConsoleSummary) { Write-BaselineConsole -Summary $summary -Rows $rows.ToArray() -RefInfo $refInfo }
  $findings = @($script:Findings.ToArray())
  $resultToken = Get-OpenFindingResultToken -Findings $findings -Strict:$Strict -Failed:([bool]$refInfo.Error)
  Get-V2ResultObject -ScriptName '42-Client-SecurityBaseline-Report-IntuneRef.ps1' -Mode $Mode -Result $resultToken -Findings $findings -Summary $summary -Metadata @{ Rows = @($rows.ToArray()); RefInfo = $refInfo }
}

$v2Result = Invoke-Capability42Main
Write-ResultObject -ResultObject $v2Result -OutputFormat $OutputFormat -OutputPath $OutputPath
if ($PassThru) { $v2Result }
$resultToken = $v2Result.Result
exit (Get-V2ExitCode -Result $resultToken)
