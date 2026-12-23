<#
.SYNOPSIS
Rollback snapshot, rollback task, and in-process restore for the kill switch.

.DESCRIPTION
The state before the isolation is embedded in a scheduled task before anything
changes. With a due time the task runs by itself; without one it is the manual
way back: Start-ScheduledTask -TaskName <name>.
#>

# Tokens are replaced by validated text in New-KillSwitchRollbackCommand.
$script:KillSwitchRollbackTemplate = @'
$ErrorActionPreference = 'Stop'
function Write-RollbackLog { param([string]$Message) try { Add-Content -LiteralPath '__LOG__' -Value "$(Get-Date -Format s) $Message" } catch { $null = $_ } }
$failures = @()
try {
  Write-RollbackLog 'Rollback started.'
  $saved = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('__SNAPSHOT__')) | ConvertFrom-Json
  if ([int]$saved.Version -ne 4 -or @($saved.Profiles).Count -ne 3) { throw 'The embedded snapshot is invalid.' }
  $profilesRestored = $true
  foreach ($p in @($saved.Profiles)) {
    try { Set-NetFirewallProfile -Name $p.Name -Enabled ([string]$p.Enabled) -DefaultInboundAction ([string]$p.DefaultInboundAction) -DefaultOutboundAction ([string]$p.DefaultOutboundAction) -ErrorAction Stop }
    catch { $profilesRestored = $false; $failures += "Firewall profile $($p.Name): $($_.Exception.Message)" }
  }
  foreach ($a in @($saved.Adapters)) {
    try { Enable-NetAdapter -Name $a -Confirm:$false -ErrorAction Stop } catch { $failures += "Network adapter ${a}: $($_.Exception.Message)" }
  }
  foreach ($r in @($saved.ManagedRules)) {
    if (-not $profilesRestored -and $r.Action -eq 'Allow') { Write-RollbackLog "Kept $($r.Name): a profile still blocks."; continue }
    try {
      $found = @(Get-NetFirewallRule -Name $r.Name -ErrorAction SilentlyContinue | Where-Object { $null -ne $_ })
      if (@($found | Where-Object { [string]$_.Direction -ne $r.Direction -or [string]$_.Action -ne $r.Action }).Count -gt 0) { throw 'The rule was changed; it is not removed.' }
      if ($found.Count -gt 0) { Remove-NetFirewallRule -Name $r.Name -ErrorAction Stop }
    } catch { $failures += "Rule $($r.Name): $($_.Exception.Message)" }
  }
  if ($failures.Count -gt 0) { throw ($failures -join '; ') }
  if (Test-Path -LiteralPath '__REGKEY__') { Set-ItemProperty -LiteralPath '__REGKEY__' -Name 'Isolated' -Value 0 }
  Unregister-ScheduledTask -TaskName '__TASK__' -Confirm:$false -ErrorAction Stop
  Write-RollbackLog 'Rollback completed.'
} catch {
  Write-RollbackLog "ERROR: $($_.Exception.Message)"
  exit 1
}
'@

function Get-KillSwitchProfileState {
  # Settings of the three local profiles, as text, in a fixed order.
  $captured = @(Get-NetFirewallProfile -ErrorAction Stop)
  foreach ($name in 'Domain', 'Private', 'Public') {
    $match = @($captured | Where-Object { [string]$_.Name -eq $name })
    if ($match.Count -ne 1) { throw "Firewall profile '$name' must be present exactly once." }
    $state = [pscustomobject][ordered]@{
      Name = $name
      Enabled = [string]$match[0].Enabled
      DefaultInboundAction = [string]$match[0].DefaultInboundAction
      DefaultOutboundAction = [string]$match[0].DefaultOutboundAction
    }
    if ($state.Enabled -notin 'True', 'False', 'NotConfigured') { throw "Firewall profile '$name' has an unknown Enabled value '$($state.Enabled)'." }
    foreach ($field in 'DefaultInboundAction', 'DefaultOutboundAction') {
      if ($state.$field -notin 'Allow', 'Block', 'NotConfigured') { throw "Firewall profile '$name' has an unknown $field value '$($state.$field)'." }
    }
    $state
  }
}

function Get-KillSwitchActiveAdapterNames {
  $names = @(Get-NetAdapter -ErrorAction Stop | Where-Object { [string]$_.Status -eq 'Up' } | ForEach-Object { [string]$_.Name })
  if ($names.Count -gt 128) { throw 'More than 128 active network adapters were found.' }
  foreach ($name in $names) {
    if ([string]::IsNullOrWhiteSpace($name) -or $name.Length -gt 256 -or $name -match '[\x00-\x1f]') { throw 'A network adapter has an invalid name.' }
  }
  return $names
}

function Get-KillSwitchSnapshot {
  param([Parameter(Mandatory)][object[]]$ManagedRules, [switch]$IncludeAdapters)

  $adapters = if ($IncludeAdapters) { @(Get-KillSwitchActiveAdapterNames) } else { @() }
  $identities = @($ManagedRules | ForEach-Object { [pscustomobject][ordered]@{ Name = $_.Name; Direction = $_.Direction; Action = $_.Action } })
  Assert-ManagedFirewallRules -Rules $identities
  return [pscustomobject][ordered]@{
    Version = 4
    Profiles = @(Get-KillSwitchProfileState)
    Adapters = @($adapters)
    ManagedRules = $identities
  }
}

function New-KillSwitchRollbackCommand {
  param(
    [Parameter(Mandatory)][string]$SnapshotJson,
    [Parameter(Mandatory)][ValidatePattern('^[A-Za-z0-9_-]+$')][string]$TaskName,
    [Parameter(Mandatory)][string]$RegKey,
    [Parameter(Mandatory)][string]$LogDirectory
  )

  if (-not (Test-KillSwitchRegKey -Path $RegKey)) { throw 'The registry key is not a kill-switch key.' }
  $log = (Join-Path $LogDirectory "$TaskName.log").Replace("'", "''")
  $text = $script:KillSwitchRollbackTemplate.Replace('__SNAPSHOT__', [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($SnapshotJson)))
  $text = $text.Replace('__TASK__', $TaskName).Replace('__REGKEY__', $RegKey).Replace('__LOG__', $log)
  $arguments = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand ' + [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($text))
  if ($arguments.Length -gt 30000) { throw "The rollback command exceeds 30000 characters ($($arguments.Length))." }
  return $arguments
}

function New-KillSwitchRollbackTrigger {
  # Repeats until the task has restored the network and removed itself.
  param([Parameter(Mandatory)][datetime]$At)
  return New-ScheduledTaskTrigger -Once -At $At -RepetitionInterval (New-TimeSpan -Minutes 5) -RepetitionDuration (New-TimeSpan -Hours 24)
}

function Register-KillSwitchRollback {
  param([Parameter(Mandatory)][string]$TaskName, [Parameter(Mandatory)][string]$Arguments, [int]$Minutes)

  $task = @{
    TaskName = $TaskName
    Action = New-ScheduledTaskAction -Execute (Resolve-CanonicalWindowsPowerShellPath) -Argument $Arguments
    Settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
      -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit (New-TimeSpan -Minutes 15)
    User = 'SYSTEM'
    RunLevel = 'Highest'
    ErrorAction = 'Stop'
  }
  $runAt = $null
  if ($Minutes -gt 0) {
    $runAt = (Get-Date).AddMinutes($Minutes)
    $task.Trigger = New-KillSwitchRollbackTrigger -At $runAt
  }
  Register-ScheduledTask @task | Out-Null
  return $runAt
}

function Update-KillSwitchRollbackDueTime {
  # Proves that the task still waits, and counts the minutes from now on.
  param([Parameter(Mandatory)][string]$TaskName, [Parameter(Mandatory)][int]$Minutes)

  $task = Get-ScheduledTask -TaskName $TaskName -ErrorAction Stop
  if ($null -eq $task) { throw "The rollback task '$TaskName' no longer exists." }
  if ([string](Get-OptionalProperty -Object $task -Name 'State') -eq 'Running') { throw "The rollback task '$TaskName' is already running." }
  $runAt = (Get-Date).AddMinutes($Minutes)
  Set-ScheduledTask -TaskName $TaskName -Trigger (New-KillSwitchRollbackTrigger -At $runAt) -ErrorAction Stop | Out-Null
  return $runAt
}

function Restore-KillSwitchFirewallProfiles {
  param([Parameter(Mandatory)][object[]]$Profiles)
  foreach ($p in $Profiles) {
    Set-NetFirewallProfile -Name $p.Name -Enabled $p.Enabled -DefaultInboundAction $p.DefaultInboundAction `
      -DefaultOutboundAction $p.DefaultOutboundAction -ErrorAction Stop
  }
}

function Resolve-CanonicalWindowsPowerShellPath {
  $systemDirectory = [Environment]::GetFolderPath([Environment+SpecialFolder]::System)
  if ([string]::IsNullOrWhiteSpace($systemDirectory)) {
    # Non-Windows test hosts do not expose SpecialFolder.System. This literal is
    # only a candidate and must still pass the same Get-Item validation below.
    $systemDirectory = 'C:\Windows\System32'
  }
  $candidate = Join-Path -Path $systemDirectory -ChildPath 'WindowsPowerShell\v1.0\powershell.exe'
  $item = Get-Item -LiteralPath $candidate -Force -ErrorAction Stop
  if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw 'Canonical Windows PowerShell executable must be a regular, non-reparse file.'
  }
  return [string]$item.FullName
}
