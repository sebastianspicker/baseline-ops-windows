#requires -version 5.1
<#
.SYNOPSIS
  Checks the local machine for missing security patches by comparing installed KBs against a curated JSON feed, then reports missing Critical and Zero-Day items.

.DESCRIPTION
  This script reads installed Windows hotfixes/KBs from the local system and compares them to a JSON “KB feed” (a curated list of required patches).
  It classifies missing items into:
  - MissingCriticalKBs: required/critical updates that are not installed.
  - MissingZeroDayKBs: required updates flagged as zero-day mitigations that are not installed.

  The script produces:
  - A grouped, colorized console report.
  - One v2 result object (only with -PassThru); its Summary is the report.
  - A JSON state file for auditing/monitoring.
  - An optional Application event log entry (if the event source is registered).

  It changes nothing else: there is no remediation.

  A feed that was given but cannot be used (missing file, invalid JSON, no KB list, or an invalid entry) gives FAIL.
  Without a feed no update is checked and the result is WARN.

.PARAMETER KBFeedPath
  Path to the JSON KB feed file.

  The root object must contain a KBs array with at least one entry. Supported per-item properties:
  - KB           (required) Text in the form "KB" + digits (e.g., KB5031234)
  - Title        (optional) Human readable text shown in the console output
  - IsZeroDay    (optional) true or false; a missing zero-day KB is counted separately
  - Severity     (optional) Free-form value preserved in the output
  - SupersededBy (optional) KB numbers that replace this one; any of them installed counts as installed
  - MinimumBuild (optional) Text "build.revision" (e.g., "22631.3007"); a host at or above it has the update

.PARAMETER StatePath
  Path to the JSON state file written by the script.
  Default (also for an empty value): %ProgramData%\BaselineOpsForWindows\PatchReminder\update-reminder.json,
  in a folder that only administrators can change. A template value such as PATH/TO/... is reported and the default is used.

.PARAMETER Strict
  Report FAIL instead of WARN for any open finding.

.PARAMETER PassThru
  Emits the v2 result object to the success output stream.
  Without -PassThru, the script writes no objects to the pipeline (console-only + state file + optional event log).

.PARAMETER UseInformationStream
  Changes how the console report is written.
  - Default: uses Write-UiLine (always visible; does not produce pipeline objects).
  - When set: uses Write-Information for console output (visibility depends on InformationPreference).


.PARAMETER Mode
  Accepted for the common script interface. The check has no remediation.

.PARAMETER ConfigPath
  Accepted for the common script interface. This script reads no configuration file.

.PARAMETER OutputFormat
  Output format: Console, Json, Csv, or None.

.PARAMETER OutputPath
  File path for Json/Csv output.

.PARAMETER Quiet
  Suppress console output.

.PARAMETER NoColor
  Disable colored output.

.OUTPUTS
  None by default.

  When -PassThru is specified, one v2 result object whose Summary has these properties:
  Host, Time, User, KBFeedPath, FeedStatus, StatePath, StateStatus, Strict, InstalledKBs, CheckedFeedKBs,
  CheckedFeedKBCount, MissingCriticalKBs, MissingZeroDayKBs, Errors, EventId, EventLevel

.NOTES
  Event log behavior:
  The script writes an entry into the Application log under its own source name, if that source is registered.
  Audit does not register it.

  Exit codes:
  0=OK, 2=WARN, 1=FAIL.

.EXAMPLE
  # Run with a real KB feed and write the state JSON.
  .\20-MissingPatch-Notification.ps1 -KBFeedPath $KBFeedPath -StatePath $StatePath

.EXAMPLE
  # Strict mode for monitoring: any open finding gives FAIL.
  .\20-MissingPatch-Notification.ps1 -KBFeedPath $KBFeedPath -Strict

.EXAMPLE
  # Automation-friendly usage: get the structured report and export a flat view.
  $r = .\20-MissingPatch-Notification.ps1 -KBFeedPath $KBFeedPath -PassThru
  $r.Summary | Select-Object Host, Time, FeedStatus, CheckedFeedKBCount,
                    @{n='MissingCriticalCount';e={$_.MissingCriticalKBs.Count}},
                    @{n='MissingZeroDayCount';e={$_.MissingZeroDayKBs.Count}} |
       Export-Csv -NoTypeInformation -Path ".\patch-status.csv"

.EXAMPLE
  # Filter missing zero-day KBs in the pipeline (requires -PassThru).
  .\20-MissingPatch-Notification.ps1 -KBFeedPath $KBFeedPath -PassThru |
    ForEach-Object { $_.Summary.MissingZeroDayKBs } |
    Where-Object { $_.KB -match '^KB\d+$' }
#>


[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
  [string]$KBFeedPath,
  [string]$StatePath,
  [switch]$Strict,
  [switch]$PassThru,
  [switch]$UseInformationStream

,
  [ValidateSet('Audit','Remediate')][string]$Mode = 'Audit',
  [string]$ConfigPath,
  [ValidateSet('Console','Json','Csv','None')][string]$OutputFormat = 'Console',
  [string]$OutputPath,
  [switch]$Quiet,
  [switch]$NoColor
)

. (Join-Path $PSScriptRoot '_lib/Bootstrap.ps1')
Import-Module (Join-Path $script:LibPath 'Output.psm1') -Force
Import-Module (Join-Path $script:LibPath 'EventLog.psm1') -Force
Import-Module (Join-Path $script:LibPath 'Common.psm1') -Force -DisableNameChecking
Import-Module (Join-Path $script:LibPath 'Results.psm1') -Force
Import-Module (Join-Path $script:LibPath 'Validation.psm1') -Force
Import-Module (Join-Path $script:LibPath Serialization.psm1) -Force
Import-Module (Join-Path $script:LibPath 'JsonCatalog.psm1') -Force


$script:UseInformationStream = [bool]$UseInformationStream


Set-StrictMode -Version Latest
$script:__V2Context = Initialize-V2Context -ScriptName '20-MissingPatch-Notification.ps1' -BoundParameters $PSBoundParameters `
  -Values @{ Mode = $Mode; ConfigPath = $ConfigPath; OutputFormat = $OutputFormat; OutputPath = $OutputPath; PassThru = $PassThru; Strict = $Strict; Quiet = $Quiet; NoColor = $NoColor; DeriveRemediate = $false }
if ($script:__V2Context.Quiet) { $InformationPreference = 'SilentlyContinue'; $VerbosePreference = 'SilentlyContinue' }
$script:NoColor = [bool]$script:__V2Context.NoColor
$ErrorActionPreference = 'Stop'

$isWindowsHost = ($env:OS -eq 'Windows_NT')
if (-not $isWindowsHost) {
  $summary = [pscustomobject]@{ ComputerName = $env:COMPUTERNAME; Timestamp = Get-Date; Mode = $Mode; Supported = $false; Notes = @('Skipped: this script is only supported on Windows hosts.') }
  $unsupportedResult = if ($Strict) { 'FAIL' } else { 'WARN' }
  $result = Get-V2ResultObject -ScriptName '20-MissingPatch-Notification.ps1' -Mode $Mode -Result $unsupportedResult -Findings @() -Summary $summary -Metadata @{ UnsupportedHost = $true }
  Write-ResultObject -ResultObject $result -OutputFormat $OutputFormat -OutputPath $OutputPath
  if ($PassThru) { $result }
  exit (Get-V2ExitCode -Result $unsupportedResult)
}

. (Join-Path $PSScriptRoot 'internal/20-MissingPatch-Notification.helpers.ps1')

$check = Invoke-PatchCheck -KBFeedPath $KBFeedPath -StatePath $StatePath -Strict $Strict.IsPresent
Publish-PatchReport -Report $check.Report -Mode $Mode

# V2 output contract
$resultToken = Get-OpenFindingResultToken -Findings $check.Findings -Strict:$Strict -Failed:$check.Failed
$v2Result = Get-V2ResultObject -ScriptName '20-MissingPatch-Notification.ps1' -Mode $Mode -Result $resultToken -Findings $check.Findings -Summary $check.Report -Metadata @{}
Write-ResultObject -ResultObject $v2Result -OutputFormat $OutputFormat -OutputPath $OutputPath
if ($PassThru) { $v2Result }
exit (Get-V2ExitCode -Result $resultToken)
