#requires -version 5.1
<#
.SYNOPSIS
  Capability-private configuration and event log input of script 40.
.DESCRIPTION
  Validates the whole configuration before anything is changed and reads the evidence that LSA protection is running.
#>

function Test-LsaInteger {
  param($Value, [int]$Minimum, [int]$Maximum)
  return (($Value -is [int] -or $Value -is [long]) -and $Value -ge $Minimum -and $Value -le $Maximum)
}

function Test-LsaConfigValue {
  param([string]$Name, $Value)
  if ($Name -in 'ManageRunAsPPLBoot', 'Verify', 'CollectCodeIntegrity', 'Quiet') { return ($Value -is [bool]) }
  if ($Name -in 'VerifyLookbackHours', 'CILookbackHours') { return (Test-LsaInteger -Value $Value -Minimum 1 -Maximum 168) }
  if ($Name -eq 'TargetRunAsPPL') { return (Test-LsaInteger -Value $Value -Minimum 0 -Maximum 2) }
  if ($Name -eq 'DisableMethod') { return ($Value -in 'SetZero', 'DeleteValue') }
  return ($Value -is [string])
}

# The values of a usable configuration file; throws for a file or a value that cannot be used.
function Read-LsaProtectionConfig {
  param([AllowNull()][AllowEmptyString()][string]$Path)
  $values = @{}
  $config = Read-RequiredJsonFile -Path $Path -Label 'LSA protection configuration'
  if ($null -eq $config) { return $values }
  $names = 'TargetRunAsPPL', 'ManageRunAsPPLBoot', 'DisableMethod', 'Verify', 'VerifyLookbackHours', 'CollectCodeIntegrity', 'CILookbackHours', 'ExportPath', 'Quiet'
  foreach ($name in $names) {
    $value = Get-OptionalProperty -Object $config -Name $name
    if ($null -eq $value) { continue }
    if (-not (Test-LsaConfigValue -Name $name -Value $value)) { throw "$name is not valid: $value" }
    $values[$name] = $value
  }
  return $values
}

function Add-LsaConfigFailure {
  param([hashtable]$RunState, [string]$Problem)
  if ($Mode -eq 'Remediate') {
    Add-Finding -FindingList $RunState.findings -Code 'LSA-ConfigRequiredForRemediate' -Severity 'High' `
      -Message 'Remediate was requested with input that cannot be used; no registry value was changed.'
  }
  Add-Finding -FindingList $RunState.findings -Code 'LSA-ConfigLoadFailed' -Severity 'High' -Message $Problem
}

function Initialize-LsaProtectionConfiguration {
  param([hashtable]$RunState)
  $config = @{ TargetRunAsPPL = 2; ManageRunAsPPLBoot = $false; DisableMethod = 'SetZero'; Verify = $false; VerifyLookbackHours = 24
    CollectCodeIntegrity = $false; CILookbackHours = 24; ExportPath = $null; Quiet = $false }
  $values = @{}
  $RunState.blocked = $false
  try { $values = Read-LsaProtectionConfig -Path $ConfigPath }
  catch {
    $RunState.blocked = $true
    Add-LsaConfigFailure -RunState $RunState -Problem "The configuration cannot be used: $($_.Exception.Message)"
  }
  if ($LegacyArgs) {
    $RunState.blocked = $true
    Add-Finding -FindingList $RunState.findings -Code 'LSA-LegacyArgsIgnored' -Severity 'High' `
      -Message 'Positional arguments are not read; use -ConfigPath. Remediate changes nothing while they are given.'
  }
  foreach ($key in $values.Keys) { $config[$key] = $values[$key] }
  $RunState.explicitTarget = $values.ContainsKey('TargetRunAsPPL')
  $config.ExportPath = Resolve-OperatorControlledOutputPath -ExplicitPath $OutputPath `
    -ConfiguredPath $values['ExportPath'] -SettingName 'ExportPath'
  if ($Quiet) { $config.Quiet = $true }
  $RunState.config = $config
}

function Get-LsaLastStart {
  try { return (Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop).LastBootUpTime }
  catch { return $null }
}

# Event 12 of Wininit is written when LSASS starts as a protected process; its text is localized and not read.
function Get-LsaProtectionWinInitEvent {
  param([Parameter(Mandatory)][int]$LookbackHours)
  $since = Get-LsaLastStart
  $start = if ($since) { ([datetime]$since).AddMinutes(-5) } else { (Get-Date).AddHours(-1 * $LookbackHours) }
  $result = [pscustomobject]@{ Found = $false; TimeCreated = $null; EventRecordId = $null; Message = $null; Error = $null }
  try {
    $filter = @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-Wininit'; Id = 12; StartTime = $start }
    $match = Get-WinEvent -FilterHashtable $filter -MaxEvents 1 -ErrorAction Stop | Select-Object -First 1
  } catch {
    if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { $result.Error = $_.Exception.Message }
    return $result
  }
  if ($match) {
    $result.Found = $true
    $result.TimeCreated = $match.TimeCreated
    $result.EventRecordId = Get-OptionalProperty -Object $match -Name 'RecordId'
    $result.Message = Get-OptionalProperty -Object $match -Name 'Message'
  }
  return $result
}

function Get-CodeIntegrityLsaEvents {
  param([Parameter(Mandatory)][int]$LookbackHours)
  $log = 'Microsoft-Windows-CodeIntegrity/Operational'
  $result = [pscustomobject]@{ LogName = $log; LookbackHrs = $LookbackHours; Count = 0; Items = @(); Error = $null }
  try {
    $filter = @{ LogName = $log; Id = [int[]]@(3033, 3063, 3065, 3066); StartTime = (Get-Date).AddHours(-1 * $LookbackHours) }
    $events = @(Get-WinEvent -FilterHashtable $filter -ErrorAction Stop | Sort-Object TimeCreated -Descending)
  } catch {
    if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { $result.Error = $_.Exception.Message }
    return $result
  }
  $result.Items = @($events | Where-Object { $_.Message -match '(?i)lsass\.exe' } | ForEach-Object {
      [pscustomobject]@{ TimeCreated = $_.TimeCreated; Id = $_.Id; ProviderName = $_.ProviderName; EventRecordId = $_.RecordId; Message = $_.Message }
    })
  $result.Count = $result.Items.Count
  return $result
}

function Add-LsaVerificationFinding {
  param([hashtable]$RunState)
  $check = $RunState.verification
  if ($null -eq $check -or $check.Found -or $RunState.config.TargetRunAsPPL -eq 0) { return }
  if ($check.Error) {
    Add-Finding -FindingList $RunState.findings -Code 'LSA-PPL-NotVerified' -Severity 'Medium' -Message "LSA protection could not be verified: $($check.Error)"
    return
  }
  Add-Finding -FindingList $RunState.findings -Code 'LSA-PPL-NotRunning' -Severity 'High' -Message 'LSASS did not start as a protected process (no Wininit event 12). Restart the computer.'
}

function Add-LsaCodeIntegrityFinding {
  param([hashtable]$RunState)
  $events = $RunState.codeIntegrity
  if ($null -eq $events) { return }
  if ($events.Error) {
    Add-Finding -FindingList $RunState.findings -Code 'LSA-CodeIntegrity-Unreadable' -Severity 'Medium' -Message "The CodeIntegrity log could not be checked: $($events.Error)"
  } elseif ($events.Count -gt 0) {
    Add-Finding -FindingList $RunState.findings -Code 'LSA-CodeIntegrity-Events' -Severity 'Low' -Message "$($events.Count) CodeIntegrity event(s) name lsass.exe; check them for plug-ins that protection blocks."
  }
}

function Add-LsaEvidence {
  param([hashtable]$RunState)
  $config = $RunState.config
  $RunState.verification = if ($config.Verify) { Get-LsaProtectionWinInitEvent -LookbackHours $config.VerifyLookbackHours } else { $null }
  $RunState.codeIntegrity = if ($config.CollectCodeIntegrity) { Get-CodeIntegrityLsaEvents -LookbackHours $config.CILookbackHours } else { $null }
  Add-LsaVerificationFinding -RunState $RunState
  Add-LsaCodeIntegrityFinding -RunState $RunState
}
