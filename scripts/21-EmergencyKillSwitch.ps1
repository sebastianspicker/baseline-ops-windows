#requires -version 5.1
<#
.SYNOPSIS
  Immediately isolates a Windows host during an incident by enforcing a "block all" network posture using Windows Firewall,
  with optional break-glass access, optional adapter shutdown, and optional automatic rollback.

.DESCRIPTION
  This script is an emergency kill switch for incident response. It is designed to be run locally or remotely with administrative rights.
  Without -Mode Remediate it changes nothing and reports whether an earlier activation is still in place.

  Actions with -Mode Remediate (in order, after one confirmation that names them all):
  1) Saves the current firewall profiles, and the active adapters with -DisableAdapters.
  2) Registers a rollback task. With -AutoRollbackMinutes it runs by itself; otherwise it is started by hand.
  3) Creates run-scoped firewall rules that block all inbound and outbound traffic. With a break-glass address, only
     the break-glass port stays open for that address; other existing allow rules are overridden by block rules.
  4) Sets all firewall profiles to block inbound and outbound traffic, and reads the effective settings back.
  5) Writes a quarantine flag to the registry (time, reason, optional user).
  6) With -DisableAdapters, disables the active network adapters.

  Safety behavior:
  - A second activation is refused while rules or a rollback task of an earlier one exist.
  - If the isolation cannot be completed before the profiles are set, the changes are taken back.
  - IsolationActive is true only when the rules exist and the effective profiles block all traffic.

.PARAMETER Reason
  A human-readable reason that is written to the registry and included in the event message, for auditing and automation.

.PARAMETER DisableAdapters
  If set, disables all network adapters that are currently in "Up" state. JSON DisableAdapters is ignored.
  This is extremely disruptive and should only be used when losing remote connectivity is acceptable.

.PARAMETER BreakGlassRemoteAddress
  One or more remote IP addresses or CIDR subnets that stay allowed inbound (break-glass).
  Use this to preserve a controlled recovery path (for example, an admin jump host subnet).
  Accepted on the command line only. A prefix length of 0 is refused.

.PARAMETER BreakGlassLocalPort
  The TCP destination port exposed to BreakGlassRemoteAddress. Defaults to 3389. Accepted on the command line only.

.PARAMETER AutoRollbackMinutes
  If greater than 0, the rollback task runs this many minutes after the isolation started. It
  - restores the saved firewall profile settings,
  - re-enables the adapters that this run disabled,
  - removes the kill-switch firewall rules created by this run, and then itself.
  It repeats every five minutes until it succeeds. Use this to reduce the risk of permanent lockout when executing
  remotely. Accepted on the command line only. With 0, start the task by hand to end the isolation:
  Start-ScheduledTask -TaskName <Summary.Effective.RollbackTaskName>

.PARAMETER ConfigJsonPath
  Optional path to a JSON configuration file. A file that is missing or invalid ends the run before any change.

.PARAMETER ConfigJsonRaw
  Optional raw JSON string, instead of a file. Invalid text ends the run before any change.

.PARAMETER Mode
  Execution mode. 'Audit' reports only; 'Remediate' applies changes.

.PARAMETER ConfigPath
  Same as ConfigJsonPath, for a uniform command line.

.PARAMETER OutputFormat
  Output format: Console, Json, Csv, or None.

.PARAMETER OutputPath
  File path for Json/Csv output.

.PARAMETER PassThru
  Emit structured v2 result object to pipeline.

.PARAMETER Strict
  Treat warnings as failures.

.PARAMETER Quiet
  Suppress console output.

.PARAMETER NoColor
  Disable colored output.

.OUTPUTS
  System.Management.Automation.PSCustomObject

  The script writes exactly one object to the success pipeline with run metadata, effective configuration,
  action results, outcome status (IsolationActive), and an error list.

.NOTES
  Requirements:
  - Administrative privileges are required.

  Operational considerations:
  - Running with -DisableAdapters can immediately drop the current remote session.
  - Break-glass should be planned in advance (known management subnet/IPs).
  - AutoRollback is a safety control; ensure it aligns with the incident-response policy.

.EXAMPLE
  PS> .\21-EmergencyKillSwitch.ps1

  Changes nothing. Reports whether an earlier activation is still in place.

.EXAMPLE
  PS> .\21-EmergencyKillSwitch.ps1 -Mode Remediate -Reason "Suspected malware beaconing"

  Isolates the host after a confirmation, without break-glass access and without an automatic rollback.

.EXAMPLE
  PS> .\21-EmergencyKillSwitch.ps1 -Mode Remediate -BreakGlassRemoteAddress "10.10.10.0/24","203.0.113.10" -AutoRollbackMinutes 30

  Isolates the host, keeps TCP 3389 open for the named subnet and address, and undoes the isolation after 30 minutes.

.EXAMPLE
  PS> .\21-EmergencyKillSwitch.ps1 -Mode Remediate -DisableAdapters -AutoRollbackMinutes 10 -Confirm:$false

  Isolates the host including its network adapters, without a confirmation, and undoes it after 10 minutes.

.EXAMPLE
  PS> $r = .\21-EmergencyKillSwitch.ps1 -Mode Remediate -ConfigJsonPath $ConfigJsonPath -Confirm:$false -PassThru
  PS> $r.Summary.Errors | Out-String

  Uses a JSON configuration and keeps the structured result.

#>


[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
  [string]$Reason = "Incident/Compromise/Manual KillSwitch",
  [switch]$DisableAdapters,
  [string[]]$BreakGlassRemoteAddress = @(),
  [ValidateRange(1, 65535)]
  [int]$BreakGlassLocalPort = 3389,
  [ValidateRange(0, 1440)]
  [int]$AutoRollbackMinutes = 0,

  [string]$ConfigJsonPath,
  [string]$ConfigJsonRaw

,
  [ValidateSet('Audit','Remediate')][string]$Mode = 'Audit',
  [string]$ConfigPath,
  [ValidateSet('Console','Json','Csv','None')][string]$OutputFormat = 'Console',
  [string]$OutputPath,
  [switch]$PassThru,
  [switch]$Strict,
  [switch]$Quiet,
  [switch]$NoColor
)

. (Join-Path $PSScriptRoot '_lib/Bootstrap.ps1')
function Initialize-Capability21Runtime {
  param($EntryBoundParameters)
  $RunState = @{

  }
Import-Module (Join-Path $script:LibPath 'Common.psm1') -Force -DisableNameChecking
Import-Module (Join-Path $script:LibPath 'Output.psm1') -Force
Import-Module (Join-Path $script:LibPath 'EventLog.psm1') -Force
Import-Module (Join-Path $script:LibPath 'Results.psm1') -Force
Import-Module (Join-Path $script:LibPath 'Validation.psm1') -Force
Import-Module (Join-Path $script:LibPath 'Console.psm1') -Force
Import-Module (Join-Path $script:LibPath Serialization.psm1) -Force


Set-StrictMode -Version Latest
$script:__V2Context = Initialize-V2Context -ScriptName '21-EmergencyKillSwitch.ps1' -BoundParameters $EntryBoundParameters `
  -Values @{ Mode = $Mode; ConfigPath = $ConfigPath; OutputFormat = $OutputFormat; OutputPath = $OutputPath; PassThru = $PassThru; Strict = $Strict; Quiet = $Quiet; NoColor = $NoColor; DeriveRemediate = $true }
$RunState.Remediate = [bool]$script:__V2Context.Remediate
if ($script:__V2Context.Quiet) { $InformationPreference = 'SilentlyContinue'; $VerbosePreference = 'SilentlyContinue' }
$script:NoColor = [bool]$script:__V2Context.NoColor
$ErrorActionPreference = 'Stop'
$RunState.Findings = Get-FindingsList

$RunState.isWindowsHost = ($env:OS -eq 'Windows_NT')
  $script:RunState = $RunState
}

. Initialize-Capability21Runtime -EntryBoundParameters $PSBoundParameters
if (-not $RunState.isWindowsHost) {
  $summary = [pscustomobject]@{
    ComputerName = $env:COMPUTERNAME
    Timestamp    = Get-Date
    Mode         = $Mode
    Supported    = $false
    Notes        = @('Skipped: this script is only supported on Windows hosts.')
  }
  $resultToken = if ($Strict) { 'FAIL' } else { 'WARN' }
  $result = Get-V2ResultObject -ScriptName '21-EmergencyKillSwitch.ps1' -Mode $Mode -Result $resultToken -Findings @($RunState.Findings.ToArray()) -Summary $summary -Metadata @{ UnsupportedHost = $true }
  Write-ResultObject -ResultObject $result -OutputFormat $OutputFormat -OutputPath $OutputPath
  if ($PassThru) { $result }
  exit (Get-V2ExitCode -Result $resultToken)
}

. (Join-Path $PSScriptRoot 'internal/21-EmergencyKillSwitch.helpers.ps1')

function New-KillSwitchEffectiveSettings {
  # Command line values; the configuration file can change only some of them.
  param([Parameter(Mandatory)][string]$RunId)

  return [ordered]@{
    Reason                   = $Reason
    DisableAdapters          = $DisableAdapters.IsPresent
    BreakGlassRemoteAddress  = @($BreakGlassRemoteAddress)
    BreakGlassLocalPort      = $BreakGlassLocalPort
    AutoRollbackMinutes      = $AutoRollbackMinutes
    EventSource              = 'KillSwitch'
    EventLog                 = 'Application'
    EventId                  = 9001
    RegKey                   = 'HKLM:\SOFTWARE\KillSwitch\Quarantine'
    RulePrefix               = 'KILLSWITCH'
    TaskName                 = 'KILLSWITCH-ROLLBACK'
    IncludeUserInRegistry    = $true
    DisabledAdapters         = @()
    RollbackRunId            = $RunId
    RollbackTaskName         = "KILLSWITCH-ROLLBACK-$RunId"
    RollbackSnapshot         = $null
    RollbackSnapshotEmbedded = $false
    RollbackSnapshotSha256   = $null
    RollbackRunAt            = $null
  }
}

function Initialize-EmergencyKillSwitchState {
  param([hashtable]$RunState)

  $RunState.createdManagedRules = [System.Collections.Generic.List[object]]::new()
  $RunState.rollbackRegistered = $false
  $RunState.profilesTouched = $false
  $RunState.committed = $false
  $RunState.Run = [ordered]@{
    StartTime    = Get-Date
    EndTime      = $null
    Duration     = $null
    ComputerName = $env:COMPUTERNAME
    User         = "$env:USERDOMAIN\$env:USERNAME"
    IsAdmin      = Test-IsAdmin
    JsonPath     = if ($ConfigJsonPath) { $ConfigJsonPath } else { $ConfigPath }
    JsonUsed     = $false
    JsonError    = $null
    Effective    = New-KillSwitchEffectiveSettings -RunId ([guid]::NewGuid().ToString('N'))
    Actions      = [ordered]@{
      RegistryWritten       = $false
      FirewallProfileSet    = $false
      RulesCreated          = $false
      BreakGlassApplied     = $false
      AdaptersDisabled      = $false
      RollbackStateCaptured = $false
      RollbackScheduled     = $false
      ConfirmDeclined       = $false
    }
    Outcome      = [ordered]@{ IsolationActive = $false; IsolationIntended = [bool]$RunState.Remediate }
    Errors       = [System.Collections.Generic.List[string]]::new()
  }
}

function Import-KillSwitchConfiguration {
  # Applies the optional file. Every error here ends the run before any change.
  param([System.Collections.IDictionary]$BoundParameters, [hashtable]$RunState)

  $effective = $RunState.Run.Effective
  $pathSupplied = $BoundParameters.ContainsKey('ConfigJsonPath') -or $BoundParameters.ContainsKey('ConfigPath')
  $config = Try-LoadConfigJson -Path $RunState.Run.JsonPath -Raw $ConfigJsonRaw -PathSupplied $pathSupplied -RawSupplied $BoundParameters.ContainsKey('ConfigJsonRaw') -RunState $RunState
  if ($RunState.Run.JsonError) { Add-RunError "Kill-switch configuration is invalid: $($RunState.Run.JsonError)" -Code 'KS-InvalidConfig' -RunState $RunState; return }
  if ($null -eq $config) { return }
  $RunState.Run.JsonUsed = $true
  foreach ($name in 'EventId', 'RegKey', 'RulePrefix', 'TaskName', 'IncludeUserInRegistry') { $effective.$name = Get-ConfigValue -Config $config -Name $name -Default $effective.$name }
  $effective.RollbackTaskName = "$($effective.TaskName)-$($effective.RollbackRunId)"
  Add-KillSwitchIgnoredFieldFinding -Config $config -RunState $RunState
}

function Add-KillSwitchIgnoredFieldFinding {
  param([Parameter(Mandatory)]$Config, [hashtable]$RunState)

  $effective = $RunState.Run.Effective
  $ignored = @('EventSource', 'EventLog' | Where-Object { (Get-ConfigValue -Config $Config -Name $_ -Default $effective.$_) -ne $effective.$_ })
  if ((Get-ConfigValue -Config $Config -Name 'DisableAdapters' -Default $false) -and -not $effective.DisableAdapters) { $ignored += 'DisableAdapters' }
  if ($ignored.Count -eq 0) { return }
  $message = "These settings of the configuration file are ignored: $($ignored -join ', '). Use -DisableAdapters to disable network adapters; the event source is fixed."
  Write-Warning $message
  $null = Add-Finding -FindingList $RunState.Findings -Code 'KS-ConfigFieldIgnored' -Severity 'Low' -Message $message -TimeUtc
}

function Assert-KillSwitchSettings {
  param([hashtable]$RunState)

  $effective = $RunState.Run.Effective
  if (-not (Test-KillSwitchRegKey -Path $effective.RegKey)) {
    Add-RunError "RegKey '$($effective.RegKey)' must be a key below HKLM:\SOFTWARE\KillSwitch." -Code 'KS-InvalidRegKey' -RunState $RunState
  }
  if ($effective.RulePrefix -notmatch '^[a-zA-Z0-9_-]{1,64}$') {
    Add-RunError "RulePrefix '$($effective.RulePrefix)' must be 1 to 64 letters, digits, hyphens, or underscores." -Code 'KS-InvalidRulePrefix' -RunState $RunState
  }
  if ($effective.TaskName -notmatch '^[a-zA-Z0-9_-]{1,128}$') {
    Add-RunError "TaskName '$($effective.TaskName)' must be 1 to 128 letters, digits, hyphens, or underscores." -Code 'KS-InvalidTaskName' -RunState $RunState
  }
  try { Assert-KillSwitchAddressList -Value $effective.BreakGlassRemoteAddress } catch { Add-RunError $_.Exception.Message -Code 'KS-InvalidBreakGlassAddress' -RunState $RunState }
  if ($RunState.Remediate -and -not $RunState.Run.IsAdmin) {
    Add-RunError 'Administrative privileges are required for remediation.' -Code 'KS-AdminRequired' -RunState $RunState
  }
}

function Write-KillSwitchEvent {
  param([hashtable]$RunState)

  $run = $RunState.Run
  $null = Ensure-EventSource -Source $run.Effective.EventSource -LogName $run.Effective.EventLog -Mode $Mode -WhatIf:$WhatIfPreference
  $level = if ($run.Errors.Count -gt 0) { 'Error' } elseif ($run.Outcome.IsolationActive) { 'Warning' } else { 'Information' }
  $message = @(
    "Kill switch run completed. IsolationActive: $($run.Outcome.IsolationActive)"
    "Reason: $($run.Effective.Reason)"
    "Break-glass: $($run.Effective.BreakGlassRemoteAddress -join ', ')"
    "Rollback task: $($run.Effective.RollbackTaskName), due: $($run.Effective.RollbackRunAt)"
    "Disabled adapters: $($run.Effective.DisabledAdapters -join ', ')"
    "Errors: $($run.Errors -join ' | ')"
  ) -join "`n"
  Write-HealthEvent -Source $run.Effective.EventSource -LogName $run.Effective.EventLog -Id $run.Effective.EventId -Message $message -Level $level
}

function Add-KillSwitchRunFindings {
  param([hashtable]$RunState)

  $run = $RunState.Run
  if ($run.Outcome.IsolationActive) {
    $undo = if ($run.Effective.RollbackRunAt) { "It ends at $($run.Effective.RollbackRunAt)." } elseif ($RunState.rollbackRegistered) { "To end it, run: Start-ScheduledTask -TaskName '$($run.Effective.RollbackTaskName)'." } else { 'No rollback task exists.' }
    $null = Add-Finding -FindingList $RunState.Findings -Code 'KS-IsolationActive' -Severity 'Medium' -Message "This host is isolated. $undo" -TimeUtc
  } elseif ($run.Actions.ConfirmDeclined) {
    $null = Add-Finding -FindingList $RunState.Findings -Code 'KS-ActionsDeclinedOrDryRun' -Severity 'Medium' -Message 'Kill switch ran but no protective actions were completed.' -TimeUtc
  }
}

function Invoke-Capability21Main {
  param($EntryBoundParameters, $EntryCmdlet, [hashtable]$RunState)

  Initialize-EmergencyKillSwitchState -RunState $RunState
  Import-KillSwitchConfiguration -BoundParameters $EntryBoundParameters -RunState $RunState
  Assert-KillSwitchSettings -RunState $RunState
  if ($RunState.Run.Errors.Count -eq 0) {
    if ($RunState.Remediate) {
      Invoke-KillSwitchActivation -EntryCmdlet $EntryCmdlet -DryRun:$WhatIfPreference -RunState $RunState
      Add-KillSwitchRunFindings -RunState $RunState
      if (-not $WhatIfPreference) { Write-KillSwitchEvent -RunState $RunState }
    } else {
      Add-KillSwitchAuditFindings -RunState $RunState
    }
  }
  Invoke-KillSwitchConsoleSummary -RunState $RunState
}

Invoke-Capability21Main -EntryBoundParameters $PSBoundParameters -EntryCmdlet $PSCmdlet -RunState $RunState
$resultToken = Get-OpenFindingResultToken -Findings $RunState.Findings.ToArray() -Strict:$Strict -Failed:($RunState.Run.Errors.Count -gt 0)
$v2Result = Get-V2ResultObject -ScriptName '21-EmergencyKillSwitch.ps1' -Mode $Mode -Result $resultToken -Findings @($RunState.Findings.ToArray()) -Summary ([pscustomobject]$RunState.Run) -Metadata @{}
Write-ResultObject -ResultObject $v2Result -OutputFormat $OutputFormat -OutputPath $OutputPath
if ($PassThru) { $v2Result }
exit (Get-V2ExitCode -Result $resultToken)
