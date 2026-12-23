#requires -version 5.1
<#
.SYNOPSIS
  Audits and optionally enforces secure “remote access guardrails” on a Windows endpoint by aligning RDP, Remote Assistance, Windows Firewall, and local group membership to a defined policy.
.DESCRIPTION
  This script implements an audit-first approach for remote access hardening.
  It evaluates the local system against a policy (“catalog”) and produces:
  - Console output with colored status and readable lists.
  - A v2 result object with -PassThru (for automation and reporting).
  - A JSON proof file with drift, changes, and the values from before each change.
  - An Application event log entry summarizing compliance and actions, if the event source is registered.
  Policy input is taken from a JSON catalog. Without a catalog the script uses built-in safe defaults, which switch RDP off. A catalog that is given but cannot be used, or that holds an unknown setting or value, ends the run as FAIL before any change. A section that the catalog leaves out is not checked. The built-in defaults do not enforce local group membership; that needs a catalog with EnforceGroupMembership and a non-empty AllowedGroups list.
  Guardrail areas:
  - RDP configuration (registry-based): enable/disable, NLA, security layer, encryption level, RDP port, Restricted Admin, password saving policy.
  - Windows Defender Firewall: disables local built-in “Remote Desktop” inbound rules, also while RDP is wanted, and enforces scoped local inbound rules for RDP (TCP; UDP allowed or blocked).
  - Group Policy: reports policy values that override the local RDP settings.
  - Local group “Remote Desktop Users”: enforces an allowlist by name or SID (optionally exact membership), always keeping BUILTIN\Administrators.
  - Remote Assistance (policy registry): enable/disable solicited/unsolicited assistance and ticket lifetime.
  Running with the default `-Mode Audit` performs an audit only (no changes). With `-Mode Remediate`, the script attempts to apply changes to reach the desired state.
.PARAMETER CatalogPath
  Optional path to a policy catalog JSON file that defines the desired state. RDP.Enable is required in the RDP section.
.PARAMETER ConfigPath
  Optional path to a config JSON file that names the catalog in RDP.CatalogPath. The catalog must be on a local drive.
  This parameter is used only when CatalogPath is not provided.
.PARAMETER ProofPath
  Path to the JSON proof file written at the end of execution.
  The proof file contains a structured object that mirrors the pipeline output (timestamp, host identity, drift, changes, notes, etc.).
  The parent directory is created if it does not exist.
.PARAMETER Strict
  Treat open findings as failures: FAIL instead of WARN, and event 4850 instead of 4840.
.PARAMETER Mode
  Execution mode. 'Audit' reports only; 'Remediate' applies changes.
.PARAMETER OutputFormat
  Output format: Console, Json, Csv, or None.
.PARAMETER OutputPath
  File path for Json/Csv output.
.PARAMETER PassThru
  Emit structured v2 result object to pipeline.
.PARAMETER Quiet
  Suppress console output.
.PARAMETER NoColor
  Disable colored output.
.OUTPUTS
  With -PassThru, one v2 result object. Metadata holds Changed, Previous (the state before each change), and Notes.
.EXAMPLE
  .\14-SecureRemoteAccessGuardrails.ps1
  Runs an audit only using the configured catalog or built-in defaults.
  Writes a console summary, an event log entry, and the proof JSON.
.EXAMPLE
  .\14-SecureRemoteAccessGuardrails.ps1 -CatalogPath $CatalogPath
  Runs an audit using an explicit policy catalog file.
.EXAMPLE
  .\14-SecureRemoteAccessGuardrails.ps1 -Mode Remediate -WhatIf
  Shows which changes would be applied to enforce the desired state, without making changes.
.EXAMPLE
  .\14-SecureRemoteAccessGuardrails.ps1 -Mode Remediate -Confirm
  Prompts before applying enforcement changes.
.EXAMPLE
  $r = .\14-SecureRemoteAccessGuardrails.ps1 -Mode Remediate -PassThru
  $r.Metadata.Previous
  Runs remediation and lists the values from before each change.
.EXAMPLE
  .\14-SecureRemoteAccessGuardrails.ps1 -Strict -PassThru | ConvertTo-Json -Depth 6
  Runs in strict mode (drift is treated as attention) and prints the result object as JSON.
.NOTES
  Safety and operational guidance:
  - Remediation can disable or restrict remote access; run with -WhatIf first and ensure console access is available.
  - Remediation may require elevation; audit can still run without elevation but changes may fail.
  - The script intentionally keeps console output separate from pipeline output for reliable automation.
  - The script writes a proof JSON file for compliance evidence and troubleshooting.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
param(
  [string]$CatalogPath,
  [switch]$Strict,
  [string]$ConfigPath,
  [string]$ProofPath
,
  [ValidateSet('Audit','Remediate')][string]$Mode = 'Audit',
  [ValidateSet('Console','Json','Csv','None')][string]$OutputFormat = 'Console',
  [string]$OutputPath,
  [switch]$PassThru,
  [switch]$Quiet,
  [switch]$NoColor
)
. (Join-Path $PSScriptRoot '_lib/Bootstrap.ps1')
. (Join-Path $PSScriptRoot 'internal/14-SecureRemoteAccessGuardrails.dependencies.ps1')
Set-StrictMode -Version Latest
$script:__V2Context = Initialize-V2Context -ScriptName '14-SecureRemoteAccessGuardrails.ps1' -BoundParameters $PSBoundParameters `
  -Values @{ Mode = $Mode; ConfigPath = $ConfigPath; OutputFormat = $OutputFormat; OutputPath = $OutputPath; PassThru = $PassThru; Strict = $Strict; Quiet = $Quiet; NoColor = $NoColor; DeriveRemediate = $true }
$Remediate = [bool]$script:__V2Context.Remediate
if ($script:__V2Context.Quiet) { $InformationPreference = 'SilentlyContinue'; $VerbosePreference = 'SilentlyContinue' }
$script:NoColor = [bool]$script:__V2Context.NoColor
$ErrorActionPreference = 'Stop'

$isWindowsHost = ($env:OS -eq 'Windows_NT')
if (-not $isWindowsHost) {
  $summary = [pscustomobject]@{ ComputerName = $env:COMPUTERNAME; Timestamp = Get-Date; Mode = $Mode; Supported = $false; Notes = @('Skipped: this script is only supported on Windows hosts.') }
  $unsupportedResult = if ($Strict) { 'FAIL' } else { 'WARN' }
  $result = Get-V2ResultObject -ScriptName '14-SecureRemoteAccessGuardrails.ps1' -Mode $Mode -Result $unsupportedResult -Findings @() -Summary $summary -Metadata @{ UnsupportedHost = $true }
  Write-ResultObject -ResultObject $result -OutputFormat $OutputFormat -OutputPath $OutputPath
  if ($PassThru) { $result }
  exit (Get-V2ExitCode -Result $unsupportedResult)
}

. (Join-Path $PSScriptRoot 'internal/14-SecureRemoteAccessGuardrails.catalog.ps1')
. (Join-Path $PSScriptRoot 'internal/14-SecureRemoteAccessGuardrails.policy.ps1')
. (Join-Path $PSScriptRoot 'internal/14-SecureRemoteAccessGuardrails.runtime.ps1')

$runState = New-RemoteAccessRunState -Remediate $Remediate -CommandContext $PSCmdlet
$runOptions = [pscustomobject]@{
  CatalogPath = $CatalogPath; ConfigPath = $ConfigPath; ProofPath = (Get-RemoteAccessProofPath $ProofPath)
  Remediate = $Remediate; Strict = [bool]$Strict; EventSource = 'SecureRemoteAccessGuardrails'; EventLog = 'Application'
}
Invoke-RemoteAccessPolicy -RunState $runState -Options $runOptions
Complete-RemoteAccessRun -RunState $runState -Options $runOptions

# V2 output contract
$resultToken = Get-OpenFindingResultToken -Findings $script:Findings.ToArray() -Strict:$Strict -Failed:$runState.HadError
$v2Result = Get-V2ResultObject -ScriptName '14-SecureRemoteAccessGuardrails.ps1' -Mode $Mode -Result $resultToken -Findings (ConvertTo-ObjectArray -InputObject $script:Findings) `
  -Summary ([pscustomobject]@{ ComputerName = $env:COMPUTERNAME; Timestamp = Get-Date; HasError = $runState.HadError; Changes = $runState.Changes.Count; ProofPath = $runOptions.ProofPath }) `
  -Metadata @{ Changed = @($runState.Changes); Previous = @($runState.Previous); Notes = @($runState.Notes) }
Write-ResultObject -ResultObject $v2Result -OutputFormat $OutputFormat -OutputPath $OutputPath
if ($PassThru) { $v2Result }
exit (Get-V2ExitCode -Result $resultToken)
