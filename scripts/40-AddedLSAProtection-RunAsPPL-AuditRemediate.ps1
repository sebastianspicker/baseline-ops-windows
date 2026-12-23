#Requires -RunAsAdministrator
#requires -version 5.1
<#
.SYNOPSIS
Audit + optional remediation for "Added LSA protection" (RunAsPPL / LSA PPL).

.DESCRIPTION
Registry:
HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\RunAsPPL (REG_DWORD)
  1 = Enabled with UEFI lock
  2 = Enabled without UEFI lock (from Windows build 22621)
  0 = Disabled (or delete the value)

Without TargetRunAsPPL in the configuration the target is 2, an existing 1 or 2 counts as on and stays, and before
build 22621 nothing is written (only 1 works there; set TargetRunAsPPL = 1 to accept the UEFI lock). The lock is set only
when the configuration names 1. A Group Policy value
(HKLM:\SOFTWARE\Policies\Microsoft\Windows\System\RunAsPPL) wins over the local one: it is reported and the local value
is not written.

Reboot required. Verification looks for Wininit Event ID 12 since the last start.

ASCII-only content for Windows PowerShell 5.1 stability.
Recommended file encoding: UTF-8 with BOM or UTF-16LE.

.CONFIGURATION
Optional JSON config, given with -ConfigPath. A file that is missing, empty, not a JSON object or holds an invalid value
ends the run with FAIL before any change.

Example JSON:
{
  "TargetRunAsPPL": 2,
  "ManageRunAsPPLBoot": false,
  "DisableMethod": "SetZero",
  "Verify": false,
  "VerifyLookbackHours": 24,
  "CollectCodeIntegrity": false,
  "CILookbackHours": 24,
  "Quiet": false
}

VerifyLookbackHours is used only when the time of the last start cannot be read.

.PARAMETER Mode
  Execution mode. 'Audit' reports only; 'Remediate' applies changes.

.PARAMETER ConfigPath
  Path to JSON configuration file.

.PARAMETER LegacyArgs
  Positional arguments are no longer read. Any value here is reported and blocks Remediate; use a configuration file.

.PARAMETER OutputFormat
  Output format: Console, Json, Csv, or None.

.PARAMETER OutputPath
  File path for Json/Csv output. Before the first change the old values are also written next to it as
  *.previous-values-<time>.json.

.PARAMETER PassThru
  Emit structured v2 result object to pipeline.

.PARAMETER Strict
  Treat warnings as failures.

.PARAMETER Quiet
  Suppress console output.

.PARAMETER NoColor
  Disable colored output.


.OUTPUTS
  None by default.
  When -PassThru is used, emits a PSCustomObject v2 result with Script, Mode, Result, Findings, Summary, and Metadata properties.

.EXAMPLE
  .\40-AddedLSAProtection-RunAsPPL-AuditRemediate.ps1

#>

[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
  [ValidateSet('Audit','Remediate')]
  [string]$Mode = 'Audit',
  [string]$ConfigPath,
  [ValidateSet('Console','Json','Csv','None')]
  [string]$OutputFormat = 'Console',
  [string]$OutputPath,
  [switch]$PassThru,
  [switch]$Strict,
  [switch]$Quiet,
  [switch]$NoColor,
  [Parameter(ValueFromRemainingArguments = $true)]
  [string[]]$LegacyArgs
)

. (Join-Path $PSScriptRoot '_lib/Bootstrap.ps1')
function Initialize-Capability40Runtime {
  param($EntryBoundParameters)
  $RunState = @{

  }
Import-Module (Join-Path $script:LibPath 'Common.psm1') -Force -DisableNameChecking
Import-Module (Join-Path $script:LibPath 'Output.psm1') -Force
Import-Module (Join-Path $script:LibPath 'Registry.psm1') -Force -DisableNameChecking
Import-Module (Join-Path $script:LibPath 'JsonCatalog.psm1') -Force
Import-Module (Join-Path $script:LibPath 'Results.psm1') -Force
Import-Module (Join-Path $script:LibPath Serialization.psm1) -Force


Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot 'internal/40-AddedLSAProtection-RunAsPPL-AuditRemediate.helpers.ps1')
. (Join-Path $PSScriptRoot 'internal/40-AddedLSAProtection-RunAsPPL-AuditRemediate.settings.ps1')
. (Join-Path $PSScriptRoot 'internal/40-AddedLSAProtection-RunAsPPL-AuditRemediate.inputs.ps1')
$script:__V2Context = Initialize-V2Context -ScriptName '40-AddedLSAProtection-RunAsPPL-AuditRemediate.ps1' -BoundParameters $EntryBoundParameters `
  -Values @{ Mode = $Mode; ConfigPath = $ConfigPath; OutputFormat = $OutputFormat; OutputPath = $OutputPath; PassThru = $PassThru; Strict = $Strict; Quiet = $Quiet; NoColor = $NoColor; DeriveRemediate = $false }
if ($script:__V2Context.Quiet) { $InformationPreference = 'SilentlyContinue'; $VerbosePreference = 'SilentlyContinue' }
$script:NoColor = [bool]$script:__V2Context.NoColor
$ErrorActionPreference = 'Stop'

$RunState.isWindowsHost = ($env:OS -eq 'Windows_NT')
  $script:RunState = $RunState
}

. Initialize-Capability40Runtime -EntryBoundParameters $PSBoundParameters
if (-not $RunState.isWindowsHost) {
  $summary = [pscustomobject]@{
    ComputerName = $env:COMPUTERNAME
    Timestamp    = Get-Date
    Mode         = $Mode
    Supported    = $false
    Notes        = @('Skipped: this script is only supported on Windows hosts.')
  }
  $unsupportedResult = if ($Strict) { 'FAIL' } else { 'WARN' }
  $result = Get-V2ResultObject -ScriptName '40-AddedLSAProtection-RunAsPPL-AuditRemediate.ps1' -Mode $Mode -Result $unsupportedResult -Findings @() -Summary $summary -Metadata @{ UnsupportedHost = $true }
  Write-ResultObject -ResultObject $result -OutputFormat $OutputFormat -OutputPath $OutputPath
  if ($PassThru) { $result }
  exit (Get-V2ExitCode -Result $unsupportedResult)
}

# ----------------------------
# MAIN
# ----------------------------
function New-LsaResult {
  param([hashtable]$RunState, $Before, $After)
  $config = $RunState.config
  return [pscustomobject]@{
    Summary = [pscustomobject]@{
      ComputerName        = $env:COMPUTERNAME
      Mode                = $Mode
      TargetRunAsPPL      = $config.TargetRunAsPPL
      ManageRunAsPPLBoot  = $config.ManageRunAsPPLBoot
      DisableMethod       = $config.DisableMethod
      RebootRequired      = $RunState.rebootRequired
      RegistryWriteFailed = $RunState.registryWriteFailed
      FindingsCount       = [int]$RunState.findings.Count
      Changes             = @($RunState.changes.ToArray())
      Timestamp           = (Get-Date)
      ConfigPathUsed      = if ($ConfigPath) { '[configured path]' } else { $null }
      ExportPathUsed      = if ($config.ExportPath) { '[configured path]' } else { $null }
      VerifyLookbackHours = $config.VerifyLookbackHours
      CILookbackHours     = $config.CILookbackHours
    }
    Current       = $Before
    After         = $After
    Findings      = @($RunState.findings.ToArray())
    Verification  = $RunState.verification
    CodeIntegrity = $RunState.codeIntegrity
  }
}

function Invoke-Capability40Main {
  param($EntryCmdlet, [hashtable]$RunState)
  Require-Admin
  $RunState.entry = $EntryCmdlet
  $RunState.findings = Get-FindingsList
  $RunState.changes = New-Object 'System.Collections.Generic.List[string]'
  $RunState.previousValues = @()
  $RunState.rebootRequired = $false
  $RunState.registryWriteFailed = $false
  Initialize-LsaProtectionConfiguration -RunState $RunState
  $RunState.build = Get-LsaOsBuild
  $RunState.settings = @(Get-LsaSetting -RunState $RunState)
  foreach ($setting in $RunState.settings) { Add-LsaSettingFinding -RunState $RunState -Setting $setting }
  $before = Get-LsaState
  if ($Mode -eq 'Remediate') { Invoke-LsaRemediation -RunState $RunState }
  Add-LsaEvidence -RunState $RunState
  $RunState.result = New-LsaResult -RunState $RunState -Before $before -After (Get-LsaState)
  if ($RunState.config.ExportPath) { Invoke-ReportExport -FindingList $RunState.findings -Summary $RunState.result.Summary -Export { Save-Json -InputObject $RunState.result -Path $RunState.config.ExportPath -Depth 8 } }
  $RunState.result.Findings = @($RunState.findings.ToArray())
  if ($OutputFormat -eq 'Console' -and -not $RunState.config.Quiet) { Write-PrettySummary -Result $RunState.result -RunState $RunState }
}
. Invoke-Capability40Main -EntryCmdlet $PSCmdlet -RunState $RunState

# V2 output contract
function Get-Capability40ResultToken {
  param([hashtable]$RunState)
  return (Get-OpenFindingResultToken -Findings @($RunState.findings) -Strict:([bool]$Strict) -Failed:([bool]($RunState.registryWriteFailed -or $RunState.blocked)))
}
$resultToken = Get-Capability40ResultToken -RunState $RunState
$metadata = @{ Current = $RunState.result.Current; After = $RunState.result.After; Verification = $RunState.verification; CodeIntegrity = $RunState.codeIntegrity; PreviousValues = @($RunState.previousValues) }
$v2Result = Get-V2ResultObject -ScriptName '40-AddedLSAProtection-RunAsPPL-AuditRemediate.ps1' -Mode $Mode -Result $resultToken -Findings (ConvertTo-ObjectArray -InputObject $RunState.findings.ToArray()) -Summary $RunState.result.Summary -Metadata $metadata
Write-ResultObject -ResultObject $v2Result -OutputFormat $OutputFormat -OutputPath $OutputPath
if ($PassThru) { $v2Result }
exit (Get-V2ExitCode -Result $resultToken)
