<#
.SYNOPSIS
Checks and repairs RDP, firewall, group membership, and Remote Assistance.
.DESCRIPTION
Every repair is read back. A finding is resolved only when the wanted state is
really in place; the previous state is kept in the result.
#>

function Add-RemoteAccessFinding {
  param([Parameter(Mandatory)]$RunState, [Parameter(Mandatory)][string]$Code, [string]$Severity = 'Medium', [Parameter(Mandatory)][string]$Message)
  $RunState.Drifts.Add($Message)
  Add-Finding -FindingList $script:Findings -Code $Code -Severity $Severity -Message $Message
  return $script:Findings[$script:Findings.Count - 1]
}

function Invoke-RemoteAccessCheck {
  # Test returns the deviation as text, or nothing. Repair runs only after ShouldProcess. Both get $Check.
  param([Parameter(Mandatory)]$RunState, [Parameter(Mandatory)][hashtable]$Check)

  try { $deviation = & $Check.Test $Check } catch {
    $null = Add-RemoteAccessFinding -RunState $RunState -Code 'RDP-CheckFailed' -Severity High -Message "$($Check.Label) could not be checked: $($_.Exception.Message)"
    $RunState.HadError = $true
    return $false
  }
  if (-not $deviation) { return $true }
  $severity = if ($Check.ContainsKey('Severity')) { $Check.Severity } else { 'Medium' }
  $finding = Add-RemoteAccessFinding -RunState $RunState -Code $Check.Code -Severity $severity -Message "$($Check.Label): $deviation"
  if (-not $RunState.Remediate -or -not $Check.ContainsKey('Repair')) { return $false }
  if (-not $RunState.CommandContext.ShouldProcess($Check.Label, $Check.Action)) { return $false }
  return Repair-RemoteAccessDeviation -RunState $RunState -Check $Check -Finding $finding -Previous ([string]$deviation)
}

function Repair-RemoteAccessDeviation {
  # Counts as repaired only when the same test finds nothing afterwards.
  param([Parameter(Mandatory)]$RunState, [Parameter(Mandatory)][hashtable]$Check, [Parameter(Mandatory)]$Finding, [string]$Previous)

  try {
    & $Check.Repair $Check
    $left = & $Check.Test $Check
    if ($left) { throw "the change did not take effect: $left" }
    $Finding | Add-Member -NotePropertyName Resolved -NotePropertyValue $true -Force
    $RunState.Changes.Add("$($Check.Label): $($Check.Action)")
    $RunState.Previous.Add([pscustomobject]@{ Target = $Check.Label; Previous = $Previous; Change = $Check.Action })
    return $true
  } catch {
    $null = Add-RemoteAccessFinding -RunState $RunState -Code 'RDP-RepairFailed' -Severity High -Message "$($Check.Label) could not be repaired: $($_.Exception.Message)"
    $RunState.HadError = $true
    return $false
  }
}

function Test-RemoteAccessDword {
  # A missing value is not 0: it counts as WhenMissing, or as a deviation.
  param([hashtable]$Check)
  $current = Get-RegDwordOrNull -Path $Check.Path -Name $Check.Name
  $known = if ($null -eq $current -and $Check.ContainsKey('WhenMissing')) { $Check.WhenMissing } else { $current }
  if ($known -eq $Check.Desired) { return }
  $shown = if ($null -eq $current) { 'not set' } else { $current }
  return "$shown, expected $($Check.Desired)"
}

function Set-RemoteAccessDword {
  param([hashtable]$Check)
  if (-not (Set-RegDword -Path $Check.Path -Name $Check.Name -Value $Check.Desired -Confirm:$false)) { throw 'the registry value could not be written' }
}

function New-RemoteAccessDwordCheck {
  param([string]$Path, [string]$Name, [int]$Desired, [string]$Code, [string]$Label, [string]$Note)
  return @{
    Path = $Path; Name = $Name; Desired = $Desired; Code = $Code; Label = $(if ($Label) { $Label } else { $Name }); Action = "Set $Name=$Desired$Note"
    Test = { param($Check) Test-RemoteAccessDword -Check $Check }; Repair = { param($Check) Set-RemoteAccessDword -Check $Check }
  }
}

function Update-RdpRegistryHardening {
  param([Parameter(Mandatory)]$RunState, [Parameter(Mandatory)]$Rdp)
  $listener = "$($RunState.ServerKey)\WinStations\RDP-Tcp"
  $layer = @{ RDP = 0; Negotiate = 1; TLS = 2 }[$Rdp.SecurityLayer]
  $encryption = @{ ClientCompatible = 2; High = 3; FIPS = 4 }[$Rdp.MinEncryptionLevel]
  $restricted = New-RemoteAccessDwordCheck 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' DisableRestrictedAdmin $(if ($Rdp.RestrictedAdmin) { 0 } else { 1 }) 'RDP-SecurityDrift'
  $restricted.WhenMissing = 1
  $saving = New-RemoteAccessDwordCheck $RunState.PolicyKey DisablePasswordSaving $(if ($Rdp.DisablePasswordSaving) { 1 } else { 0 }) 'RDP-SecurityDrift'
  $saving.WhenMissing = 0
  $checks = @(
    New-RemoteAccessDwordCheck $listener UserAuthentication $(if ($Rdp.NLA) { 1 } else { 0 }) 'RDP-ConfigDrift' 'UserAuthentication/NLA'
    New-RemoteAccessDwordCheck $listener SecurityLayer $layer 'RDP-EncryptionDrift'
    New-RemoteAccessDwordCheck $listener MinEncryptionLevel $encryption 'RDP-EncryptionDrift'
    $restricted
    $saving
  )
  foreach ($check in $checks) { $null = Invoke-RemoteAccessCheck -RunState $RunState -Check $check }
}

function Add-RdpPolicyConflicts {
  # Group Policy wins over the local value, so a local repair would change nothing.
  param([Parameter(Mandatory)]$RunState, [Parameter(Mandatory)]$Rdp)
  $layer = @{ RDP = 0; Negotiate = 1; TLS = 2 }[$Rdp.SecurityLayer]
  $encryption = @{ ClientCompatible = 2; High = 3; FIPS = 4 }[$Rdp.MinEncryptionLevel]
  $wanted = [ordered]@{ fDenyTSConnections = [int](-not $Rdp.Enable); UserAuthentication = [int]$Rdp.NLA; SecurityLayer = $layer; MinEncryptionLevel = $encryption }
  foreach ($name in $wanted.Keys) {
    $check = @{
      Path = $RunState.PolicyKey; Name = $name; Desired = $wanted[$name]; WhenMissing = $wanted[$name]; Code = 'RDP-PolicyConflict'; Severity = 'High'; Label = "Group Policy value $name"
      Test = { param($Check) $d = Test-RemoteAccessDword -Check $Check; if ($d) { "$d; it overrides the local setting" } }
    }
    $null = Invoke-RemoteAccessCheck -RunState $RunState -Check $check
  }
}

function Get-RdpRuleDefinitions {
  param([Parameter(Mandatory)]$Rdp)
  $common = @{ Group = 'Guardrails RDP Scoped'; Direction = 'Inbound'; Enabled = $true; LocalPort = [string]$Rdp.Port; Profile = @($Rdp.Profiles); Service = 'TermService' }
  $tcp = $common + @{ DisplayName = 'Guardrails RDP TCP-In Scoped'; Action = 'Allow'; Protocol = 'TCP'; RemoteAddress = @($Rdp.RemoteAddresses); Wanted = [bool]$Rdp.Enable }
  $udpAllow = $common + @{ DisplayName = 'Guardrails RDP UDP-In Scoped'; Action = 'Allow'; Protocol = 'UDP'; RemoteAddress = @($Rdp.RemoteAddresses); Wanted = [bool]($Rdp.Enable -and $Rdp.AllowUDP) }
  $udpBlock = $common + @{ DisplayName = 'Guardrails RDP UDP-In Blocked'; Action = 'Block'; Protocol = 'UDP'; RemoteAddress = @('Any'); Wanted = [bool]($Rdp.Enable -and -not $Rdp.AllowUDP) }
  return $tcp, $udpAllow, $udpBlock
}

function Get-RdpGuardrailRule {
  # One full listing: a lookup by name cannot tell "not found" from "access denied".
  param([string]$DisplayName)
  return @(Get-NetFirewallRule -PolicyStore PersistentStore -Direction Inbound -ErrorAction Stop | Where-Object { [string]$_.DisplayName -eq $DisplayName })
}

function Test-RdpGuardrailRule {
  param([hashtable]$Check)
  $rules = @(Get-RdpGuardrailRule -DisplayName $Check.Definition.DisplayName)
  if (-not $Check.Definition.Wanted) { if ($rules.Count -gt 0) { return 'the rule exists but is not wanted' }; return }
  if ($rules.Count -eq 0) { return 'the rule is missing' }
  if ($rules.Count -gt 1) { return "$($rules.Count) rules have this name" }
  $difference = @(Get-FirewallRuleDifference -Rule $rules[0] -Target (Get-FirewallRuleTarget -Definition $Check.Definition))
  if ($difference.Count -gt 0) { return ($difference | ForEach-Object { "$($_.Setting)=$($_.Previous), expected $($_.Desired)" }) -join '; ' }
}

function Set-RdpGuardrailRule {
  param([hashtable]$Check)
  $rules = @(Get-RdpGuardrailRule -DisplayName $Check.Definition.DisplayName)
  $surplus = if ($Check.Definition.Wanted) { @($rules | Select-Object -Skip 1) } else { $rules }
  foreach ($rule in $surplus) { Remove-NetFirewallRule -PolicyStore PersistentStore -Name $rule.Name -ErrorAction Stop }
  if (-not $Check.Definition.Wanted) { return }
  $target = Get-FirewallRuleTarget -Definition $Check.Definition
  if ($rules.Count -eq 0) { New-FirewallRuleFromTarget -DisplayName $Check.Definition.DisplayName -Target $target -PolicyStore PersistentStore; return }
  $difference = @(Get-FirewallRuleDifference -Rule $rules[0] -Target $target)
  if ($difference.Count -gt 0) { Set-FirewallRuleTarget -Rule $rules[0] -Difference $difference -Target $target -PolicyStore PersistentStore }
}

function Update-RdpGuardrailRule {
  param([Parameter(Mandatory)]$RunState, [Parameter(Mandatory)][hashtable]$Definition)
  $action = if ($Definition.Wanted) { "$($Definition.Action) inbound $($Definition.Protocol) $($Definition.LocalPort) from $($Definition.RemoteAddress -join ', ')" } else { 'Remove the rule' }
  return Invoke-RemoteAccessCheck -RunState $RunState -Check @{
    Label = $Definition.DisplayName; Definition = $Definition; Code = 'RDP-FirewallDrift'; Severity = 'High'; Action = $action
    Test = { param($Check) Test-RdpGuardrailRule -Check $Check }; Repair = { param($Check) Set-RdpGuardrailRule -Check $Check }
  }
}

function Test-RdpBuiltInRules {
  param([hashtable]$Check)
  $open = @(Get-NetFirewallRule -PolicyStore PersistentStore -Direction Inbound -ErrorAction Stop |
      Where-Object { [string]$_.Enabled -eq 'True' -and [string]$_.Action -ne 'Block' -and (Test-FirewallRuleNameMatch -Rule $_ -Pattern 'Remote Desktop*') })
  $Check.Open = $open
  if ($open.Count -gt 0) { return "enabled: $($open.Name -join ', ')" }
}

function Update-RdpBuiltInRules {
  # The built-in rules are open to every address, also while RDP is wanted.
  param([Parameter(Mandatory)]$RunState)
  return Invoke-RemoteAccessCheck -RunState $RunState -Check @{
    Label = 'Built-in Remote Desktop firewall rules'; Code = 'RDP-FirewallDrift'; Severity = 'High'; Action = 'Disable the rules'
    Test = { param($Check) Test-RdpBuiltInRules -Check $Check }
    Repair = { param($Check) foreach ($rule in $Check.Open) { Set-NetFirewallRule -PolicyStore PersistentStore -Name $rule.Name -Enabled 'False' -ErrorAction Stop } }
  }
}

function Update-RdpAccess {
  # Closing: switch RDP off first. Opening: scoped rule, built-in rules, port, and only then RDP itself.
  param([Parameter(Mandatory)]$RunState, [Parameter(Mandatory)]$Rdp)

  $switch = New-RemoteAccessDwordCheck $RunState.ServerKey fDenyTSConnections ([int](-not $Rdp.Enable)) 'RDP-ConfigDrift'
  $tcp, $udpAllow, $udpBlock = Get-RdpRuleDefinitions -Rdp $Rdp
  if (-not $Rdp.Enable) {
    $null = Invoke-RemoteAccessCheck -RunState $RunState -Check $switch
    foreach ($definition in $tcp, $udpAllow, $udpBlock) { $null = Update-RdpGuardrailRule -RunState $RunState -Definition $definition }
    $null = Update-RdpBuiltInRules -RunState $RunState
    return
  }
  $scoped = Update-RdpGuardrailRule -RunState $RunState -Definition $tcp
  $null = Update-RdpGuardrailRule -RunState $RunState -Definition $udpAllow
  $null = Update-RdpGuardrailRule -RunState $RunState -Definition $udpBlock
  if ($RunState.Remediate -and -not $scoped) {
    $null = Add-RemoteAccessFinding -RunState $RunState -Code 'RDP-ChangeSkipped' -Message 'The scoped firewall rule is not in place, so the built-in rules, the port, and the RDP switch were not changed.'
    return
  }
  $null = Update-RdpBuiltInRules -RunState $RunState
  $port = New-RemoteAccessDwordCheck "$($RunState.ServerKey)\WinStations\RDP-Tcp" PortNumber $Rdp.Port 'RDP-PortDrift' 'RDP port' ' (RDP uses it only after a restart of TermService or the computer; the firewall allows only the new port at once)'
  $port.WhenMissing = 3389
  $null = Invoke-RemoteAccessCheck -RunState $RunState -Check $port
  $null = Invoke-RemoteAccessCheck -RunState $RunState -Check $switch
}

function Get-RdpGroupState {
  # The group is addressed by SID, because its name depends on the Windows language.
  param([hashtable]$Check)
  $members = @(Get-LocalGroupMember -SID 'S-1-5-32-555' -ErrorAction Stop | ForEach-Object { [pscustomobject]@{ Name = [string]$_.Name; Sid = [string]$_.SID } })
  $wanted = @($Check.Allowed)
  return [pscustomobject]@{
    Members = $members
    Missing = @($wanted | Where-Object { $w = $_; @($members | Where-Object { $_.Name -eq $w -or $_.Sid -eq $w }).Count -eq 0 })
    Unexpected = @($members | Where-Object { $_.Name -notin $wanted -and $_.Sid -notin $wanted -and $_.Sid -ne 'S-1-5-32-544' })
  }
}

function Test-RdpMissingMembers { param([hashtable]$Check) $missing = @((Get-RdpGroupState -Check $Check).Missing); if ($missing.Count -gt 0) { return "missing: $($missing -join ', ')" } }
function Test-RdpUnexpectedMembers { param([hashtable]$Check) $surplus = @((Get-RdpGroupState -Check $Check).Unexpected); if ($surplus.Count -gt 0) { return "unexpected: $(($surplus | ForEach-Object { "$($_.Name) ($($_.Sid))" }) -join ', ')" } }

function Update-RdpGroupMembership {
  param([Parameter(Mandatory)]$RunState, [Parameter(Mandatory)]$Rdp)

  if (-not $Rdp.EnforceGroupMembership) { return }
  $complete = Invoke-RemoteAccessCheck -RunState $RunState -Check @{
    Label = 'Remote Desktop Users'; Allowed = @($Rdp.AllowedGroups); Code = 'RDP-GroupDrift'; Severity = 'High'; Action = "Add missing members: $(@($Rdp.AllowedGroups) -join ', ')"
    Test = { param($Check) Test-RdpMissingMembers -Check $Check }
    Repair = { param($Check) foreach ($member in (Get-RdpGroupState -Check $Check).Missing) { Add-LocalGroupMember -SID 'S-1-5-32-555' -Member $member -ErrorAction Stop } }
  }
  if (-not $Rdp.ExactMembership) { return }
  $check = @{
    Label = 'Remote Desktop Users'; Allowed = @($Rdp.AllowedGroups); Code = 'RDP-GroupDrift'; Severity = 'High'; Action = 'Remove every member that is not in AllowedGroups'
    Test = { param($Check) Test-RdpUnexpectedMembers -Check $Check }
  }
  # Never shrink the group while an allowed member is missing.
  if ($complete) { $check.Repair = { param($Check) foreach ($member in (Get-RdpGroupState -Check $Check).Unexpected) { Remove-LocalGroupMember -SID 'S-1-5-32-555' -Member $member.Sid -Confirm:$false -ErrorAction Stop } } }
  $null = Invoke-RemoteAccessCheck -RunState $RunState -Check $check
}

function Update-RemoteAssistance {
  param([Parameter(Mandatory)]$RunState, [Parameter(Mandatory)]$Assistance)
  $unsolicited = New-RemoteAccessDwordCheck $RunState.PolicyKey fAllowUnsolicited ([int]$Assistance.AllowUnsolicited) 'RDP-RemoteAssistDrift' 'RemoteAssistance fAllowUnsolicited'
  $unsolicited.WhenMissing = 0
  # Without a policy value Windows clients allow solicited assistance, so a missing value is a deviation.
  $checks = @((New-RemoteAccessDwordCheck $RunState.PolicyKey fAllowToGetHelp ([int]$Assistance.AllowSolicited) 'RDP-RemoteAssistDrift' 'RemoteAssistance fAllowToGetHelp'), $unsolicited)
  if ($Assistance.AllowSolicited) {
    $checks += New-RemoteAccessDwordCheck $RunState.PolicyKey MaxTicketExpiryUnits 0 'RDP-RemoteAssistDrift' 'RemoteAssistance MaxTicketExpiryUnits'
    $checks += New-RemoteAccessDwordCheck $RunState.PolicyKey MaxTicketExpiry $Assistance.TicketMaxLifetimeMinutes 'RDP-RemoteAssistDrift' 'RemoteAssistance MaxTicketExpiry'
  }
  foreach ($check in $checks) { $null = Invoke-RemoteAccessCheck -RunState $RunState -Check $check }
}
