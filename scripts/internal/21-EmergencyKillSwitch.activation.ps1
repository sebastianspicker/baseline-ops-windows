<#
.SYNOPSIS
Rule plan, activation, verification, and state report of the kill switch.

.DESCRIPTION
Isolation counts as active only when every managed rule exists and the
effective firewall profiles really block. A failed activation is taken back.
#>

function ConvertTo-KillSwitchAddressNumber {
  param([Parameter(Mandatory)][Net.IPAddress]$Address)
  $bytes = $Address.GetAddressBytes()
  [Array]::Reverse($bytes)
  return [bigint]::new([byte[]]($bytes + [byte]0))
}

function ConvertFrom-KillSwitchAddressNumber {
  param([Parameter(Mandatory)][bigint]$Number, [Parameter(Mandatory)][int]$Length)
  $bytes = New-Object byte[] $Length
  $source = $Number.ToByteArray()
  [Array]::Copy($source, $bytes, [Math]::Min($source.Length, $Length))
  [Array]::Reverse($bytes)
  return ([Net.IPAddress]::new($bytes)).ToString()
}

function Get-KillSwitchAddressIntervals {
  # First and last number of every entry of one address family, sorted.
  param([string[]]$Address, [Parameter(Mandatory)][int]$Length)

  $intervals = foreach ($entry in $Address) {
    $parts = $entry.Split('/')
    $ip = [Net.IPAddress]::Parse($parts[0])
    if ($ip.GetAddressBytes().Length -ne $Length) { continue }
    $prefix = if ($parts.Count -eq 2) { [int]$parts[1] } else { 8 * $Length }
    $size = [bigint]::Pow(2, (8 * $Length) - $prefix)
    $number = ConvertTo-KillSwitchAddressNumber -Address $ip
    $first = $number - ($number % $size)
    [pscustomobject]@{ First = $first; Last = $first + $size - 1 }
  }
  return @($intervals | Sort-Object First)
}

function Get-KillSwitchAddressComplement {
  # Every address outside the given addresses and subnets, as firewall ranges.
  param([Parameter(Mandatory)][string[]]$Address)

  foreach ($length in 4, 16) {
    $next = [bigint]0
    $end = [bigint]::Pow(2, 8 * $length) - 1
    foreach ($interval in @(Get-KillSwitchAddressIntervals -Address $Address -Length $length)) {
      if ($interval.First -gt $next) {
        '{0}-{1}' -f (ConvertFrom-KillSwitchAddressNumber $next $length), (ConvertFrom-KillSwitchAddressNumber ($interval.First - 1) $length)
      }
      if ($interval.Last -ge $next) { $next = $interval.Last + 1 }
    }
    if ($next -le $end) { '{0}-{1}' -f (ConvertFrom-KillSwitchAddressNumber $next $length), (ConvertFrom-KillSwitchAddressNumber $end $length) }
  }
}

function Get-KillSwitchOtherPorts {
  param([Parameter(Mandatory)][int]$Port)
  if ($Port -gt 1) { "0-$($Port - 1)" } else { '0' }
  if ($Port -lt 65535) { "$($Port + 1)-65535" }
}

function Get-KillSwitchRulePlan {
  # Existing allow rules stay in place, so block rules must cover them: block wins over allow.
  param([Parameter(Mandatory)][string]$BaseName, [AllowEmptyCollection()][string[]]$BreakGlass, [int]$Port)

  $inbound = @{ Name = "$BaseName-IN-BLOCK"; DisplayName = "$BaseName Inbound Block"; Direction = 'Inbound'; Action = 'Block'; Description = 'Kill switch: block inbound' }
  if ($BreakGlass.Count -gt 0) {
    New-KillSwitchFirewallRuleData -Name "$BaseName-BREAKGLASS-IN-ALLOW" -DisplayName "$BaseName BreakGlass Inbound Allow" -Direction Inbound -Action Allow `
      -RemoteAddress $BreakGlass -Protocol TCP -LocalPort $Port -Description 'Kill switch: break-glass inbound allow'
    New-KillSwitchFirewallRuleData -Name "$BaseName-BREAKGLASS-TCP-BLOCK" -DisplayName "$BaseName BreakGlass other TCP Block" -Direction Inbound -Action Block `
      -RemoteAddress $BreakGlass -Protocol TCP -LocalPort @(Get-KillSwitchOtherPorts -Port $Port) -Description 'Kill switch: block other TCP ports for break-glass addresses'
    New-KillSwitchFirewallRuleData -Name "$BaseName-BREAKGLASS-UDP-BLOCK" -DisplayName "$BaseName BreakGlass UDP Block" -Direction Inbound -Action Block `
      -RemoteAddress $BreakGlass -Protocol UDP -Description 'Kill switch: block UDP for break-glass addresses'
    $inbound.RemoteAddress = @(Get-KillSwitchAddressComplement -Address $BreakGlass)
  }
  New-KillSwitchFirewallRuleData @inbound
  New-KillSwitchFirewallRuleData -Name "$BaseName-OUT-BLOCK" -DisplayName "$BaseName Outbound Block" -Direction Outbound -Action Block -Description 'Kill switch: block outbound'
}

function Test-KillSwitchProfilesIsolated {
  # Reads the effective settings, because Group Policy can override the local ones.
  $profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop)
  $open = @($profiles | Where-Object {
      [string]$_.Enabled -ne 'True' -or [string]$_.DefaultInboundAction -ne 'Block' -or [string]$_.DefaultOutboundAction -ne 'Block' -or
      [string](Get-OptionalProperty -Object $_ -Name 'AllowLocalFirewallRules') -eq 'False'
    })
  return ($profiles.Count -eq 3 -and $open.Count -eq 0)
}

function Get-KillSwitchTraces {
  # Rules and rollback tasks of any earlier activation, whatever prefix it used.
  param([Parameter(Mandatory)][string]$RulePrefix, [Parameter(Mandatory)][string]$TaskPrefix)

  $suffix = '(?:IN-BLOCK|OUT-BLOCK|BREAKGLASS-IN-ALLOW|BREAKGLASS-TCP-BLOCK|BREAKGLASS-UDP-BLOCK)'
  $rulePattern = "^(?:[A-Za-z0-9_-]+-[a-fA-F0-9]{32}|$([regex]::Escape($RulePrefix)))-$suffix$"
  $taskPattern = "^(?:$([regex]::Escape($TaskPrefix))|KILLSWITCH-ROLLBACK)(?:-[a-fA-F0-9]{32})?$"
  return [pscustomobject]@{
    Rules = @(Get-NetFirewallRule -ErrorAction Stop | Where-Object { $_ -and [string]$_.Name -match $rulePattern } | ForEach-Object { [string]$_.Name })
    Tasks = @(Get-ScheduledTask -ErrorAction Stop | Where-Object { $_ -and [string]$_.TaskName -match $taskPattern } | ForEach-Object { [string]$_.TaskName })
  }
}

function Test-NoManagedFirewallRuleConflicts {
  param([Parameter(Mandatory)][string]$RulePrefix, [Parameter(Mandatory)][string]$TaskPrefix, [hashtable]$RunState)
  try {
    $traces = Get-KillSwitchTraces -RulePrefix $RulePrefix -TaskPrefix $TaskPrefix
  } catch {
    Add-RunError "Unable to inspect existing kill-switch rules and rollback tasks before the change: $($_.Exception.Message)" -Code 'Firewall-ManagedRuleConflict' -RunState $RunState
    return $false
  }
  if ($traces.Rules.Count -eq 0 -and $traces.Tasks.Count -eq 0) { return $true }
  $hint = if ($traces.Tasks.Count -gt 0) { "To end it, run: Start-ScheduledTask -TaskName '$($traces.Tasks[0])'." } else { 'No rollback task exists; remove the rules by name.' }
  Add-RunError ("An earlier kill-switch activation is still present ({0}); a second one is refused. {1}" -f ((@($traces.Rules) + @($traces.Tasks)) -join ', '), $hint) `
    -Code 'Firewall-ManagedRuleConflict' -RunState $RunState
  return $false
}

function Add-KillSwitchAuditFindings {
  param([hashtable]$RunState)

  $effective = $RunState.Run.Effective
  try {
    $traces = Get-KillSwitchTraces -RulePrefix $effective.RulePrefix -TaskPrefix $effective.TaskName
    if ($traces.Rules.Count -eq 0 -and $traces.Tasks.Count -eq 0) { return }
    $blocking = Test-KillSwitchProfilesIsolated
  } catch {
    $null = Add-Finding -FindingList $RunState.Findings -Code 'KS-StateUnknown' -Severity 'Medium' -Message "The isolation state could not be read: $($_.Exception.Message)" -TimeUtc
    return
  }
  $RunState.Run.Outcome.IsolationActive = ($blocking -and $traces.Rules.Count -gt 0)
  $null = Add-Finding -FindingList $RunState.Findings -Code 'KS-IsolationActive' -Severity 'Medium' -TimeUtc `
    -Message ("Traces of a kill-switch activation: {0}. Effective profiles block all traffic: {1}." -f ((@($traces.Rules) + @($traces.Tasks)) -join ', '), $blocking)
  if ($traces.Tasks.Count -eq 0) {
    $null = Add-Finding -FindingList $RunState.Findings -Code 'KS-RollbackMissing' -Severity 'High' -Message 'No rollback task exists for the kill-switch rules on this host.' -TimeUtc
  }
}

function Get-KillSwitchPromptText {
  param([Parameter(Mandatory)]$Effective, [string[]]$Adapters)
  $text = 'Block all inbound and outbound traffic'
  if ($Effective.BreakGlassRemoteAddress.Count -gt 0) { $text += ", except inbound TCP $($Effective.BreakGlassLocalPort) from $($Effective.BreakGlassRemoteAddress -join ', ')" }
  if ($Adapters.Count -gt 0) { $text += "; disable network adapters: $($Adapters -join ', ')" }
  if ($Effective.AutoRollbackMinutes -gt 0) { return "$text; undo after $($Effective.AutoRollbackMinutes) minutes" }
  return "$text; no automatic undo"
}

function Initialize-KillSwitchRollback {
  param([Parameter(Mandatory)][string]$SnapshotJson, [Parameter(Mandatory)][string]$LogDirectory, [hashtable]$RunState)

  $effective = $RunState.Run.Effective
  try {
    $arguments = New-KillSwitchRollbackCommand -SnapshotJson $SnapshotJson -TaskName $effective.RollbackTaskName -RegKey $effective.RegKey -LogDirectory $LogDirectory
    $effective.RollbackRunAt = Register-KillSwitchRollback -TaskName $effective.RollbackTaskName -Arguments $arguments -Minutes $effective.AutoRollbackMinutes
    $RunState.rollbackRegistered = $true
    $effective.RollbackSnapshotEmbedded = $true
    $RunState.Run.Actions.RollbackScheduled = ($effective.AutoRollbackMinutes -gt 0)
  } catch {
    if ($effective.AutoRollbackMinutes -gt 0) { throw "Auto-rollback schedule failed; aborting before the firewall change: $($_.Exception.Message)" }
    $null = Add-Finding -FindingList $RunState.Findings -Code 'KS-ManualRollbackUnavailable' -Severity 'Medium' -TimeUtc `
      -Message "The task for a manual rollback could not be registered; use the saved state in this result: $($_.Exception.Message)"
  }
}

function Enable-KillSwitchIsolation {
  param([Parameter(Mandatory)][object[]]$Plan, [hashtable]$RunState)

  $effective = $RunState.Run.Effective
  foreach ($rule in $Plan) {
    if (-not (Invoke-NewOrReplaceRule -Data $rule -RunState $RunState)) { throw "Firewall rule '$($rule.Name)' could not be created; aborting before isolation." }
    [void]$RunState.createdManagedRules.Add($rule)
  }
  if ($effective.AutoRollbackMinutes -gt 0) { $effective.RollbackRunAt = Update-KillSwitchRollbackDueTime -TaskName $effective.RollbackTaskName -Minutes $effective.AutoRollbackMinutes }
  $RunState.profilesTouched = $true
  Set-NetFirewallProfile -All -Enabled 'True' -DefaultInboundAction Block -DefaultOutboundAction Block -ErrorAction Stop
  $RunState.committed = $true
  $RunState.Run.Actions.RulesCreated = $true
  $RunState.Run.Actions.BreakGlassApplied = ($effective.BreakGlassRemoteAddress.Count -gt 0)
  $RunState.Run.Actions.FirewallProfileSet = $true
  $RunState.Run.Outcome.IsolationActive = Test-KillSwitchProfilesIsolated
  if (-not $RunState.Run.Outcome.IsolationActive) {
    Add-RunError 'The firewall was changed, but the effective profiles do not block all traffic or ignore local rules (Group Policy). The host is not fully isolated.' -Code 'KS-IsolationIncomplete' -RunState $RunState
  }
}

function Disable-KillSwitchAdapters {
  param([AllowEmptyCollection()][string[]]$Adapters, [hashtable]$RunState)

  $effective = $RunState.Run.Effective
  if ($Adapters.Count -gt 0 -and $effective.AutoRollbackMinutes -gt 0) {
    $effective.RollbackRunAt = Update-KillSwitchRollbackDueTime -TaskName $effective.RollbackTaskName -Minutes $effective.AutoRollbackMinutes
  }
  foreach ($name in $Adapters) {
    Disable-NetAdapter -Name $name -Confirm:$false -ErrorAction Stop
    $effective.DisabledAdapters += $name
    $RunState.Run.Actions.AdaptersDisabled = $true
  }
}

function Undo-PartialKillSwitchActivation {
  # Only for a run that failed before the isolation was in place. Without a snapshot nothing was changed yet.
  param([AllowNull()]$Snapshot, [hashtable]$RunState)

  if ($null -eq $Snapshot -or $RunState.committed) { return }
  try {
    if ($RunState.profilesTouched) { Restore-KillSwitchFirewallProfiles -Profiles $Snapshot.Profiles }
    if ($RunState.createdManagedRules.Count -gt 0) { Remove-ExactManagedFirewallRules -Rules @($RunState.createdManagedRules.ToArray()) }
    if ($RunState.rollbackRegistered) { Unregister-ScheduledTask -TaskName $RunState.Run.Effective.RollbackTaskName -Confirm:$false -ErrorAction Stop }
    $RunState.Run.Actions.RollbackScheduled = $false
    $RunState.Run.Effective.RollbackSnapshotEmbedded = $false
    $RunState.Run.Effective.RollbackRunAt = $null
  } catch {
    Add-RunError "The failed activation could not be taken back completely: $($_.Exception.Message) Rollback task: $($RunState.Run.Effective.RollbackTaskName)" -Code 'KS-CleanupFailed' -RunState $RunState
  }
}

function Invoke-KillSwitchActivation {
  param([Parameter(Mandatory)]$EntryCmdlet, [switch]$DryRun, [hashtable]$RunState)

  $effective = $RunState.Run.Effective
  $lock = $null
  $snapshot = $null
  try {
    $lock = if ($DryRun) { $null } else { Enter-KillSwitchRemediationLock }
    if (-not (Test-NoManagedFirewallRuleConflicts -RulePrefix $effective.RulePrefix -TaskPrefix $effective.TaskName -RunState $RunState)) { return }
    $plan = @(Get-KillSwitchRulePlan -BaseName "$($effective.RulePrefix)-$($effective.RollbackRunId)" -BreakGlass $effective.BreakGlassRemoteAddress -Port $effective.BreakGlassLocalPort)
    $snapshot = Get-KillSwitchSnapshot -ManagedRules $plan -IncludeAdapters:$effective.DisableAdapters
    $effective.RollbackSnapshot = $snapshot | ConvertTo-Json -Depth 4 -Compress
    $effective.RollbackSnapshotSha256 = Get-KillSwitchTextSha256 -Text $effective.RollbackSnapshot
    $RunState.Run.Actions.RollbackStateCaptured = $true
    if (-not $EntryCmdlet.ShouldProcess($env:COMPUTERNAME, (Get-KillSwitchPromptText -Effective $effective -Adapters $snapshot.Adapters))) {
      $RunState.Run.Actions.ConfirmDeclined = $true
      return
    }
    Initialize-KillSwitchRollback -SnapshotJson $effective.RollbackSnapshot -LogDirectory ([IO.Path]::GetDirectoryName($lock.Name)) -RunState $RunState
    Enable-KillSwitchIsolation -Plan $plan -RunState $RunState
    Set-QuarantineFlag -RegKey $effective.RegKey -ReasonText $effective.Reason -IncludeUser $effective.IncludeUserInRegistry -RunState $RunState
    Disable-KillSwitchAdapters -Adapters $snapshot.Adapters -RunState $RunState
  } catch {
    Add-RunError "Kill switch failed: $($_.Exception.Message)" -Code 'KS-ActivationFailed' -RunState $RunState
    Undo-PartialKillSwitchActivation -Snapshot $snapshot -RunState $RunState
  } finally {
    if ($null -ne $lock) { $lock.Dispose() }
  }
}

function Get-KillSwitchTextSha256 {
  param([Parameter(Mandatory)][string]$Text)
  $sha = [Security.Cryptography.SHA256]::Create()
  try { return ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Text))) -replace '-', '').ToLowerInvariant() } finally { $sha.Dispose() }
}
