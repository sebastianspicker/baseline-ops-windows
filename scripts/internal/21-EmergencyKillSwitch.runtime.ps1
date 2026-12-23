<#
.SYNOPSIS
Runtime firewall helpers for the emergency kill switch.

.DESCRIPTION
Creates and verifies the managed rules and removes them by exact identity.
#>

function Remove-ExactJustCreatedFirewallRule {
  param(
    [Parameter(Mandatory=$true)][ValidatePattern('^[A-Za-z0-9_-]+$')][ValidateLength(1,256)][string]$Name,
    [Parameter(Mandatory=$true)][ValidateSet('Inbound','Outbound')][string]$Direction,
    [Parameter(Mandatory=$true)][ValidateSet('Block','Allow')][string]$Action
  , [hashtable]$RunState)
  try {
    Remove-NetFirewallRule -Name $Name -ErrorAction Stop
    return $true
  } catch {
    $message = "Exact cleanup of just-created firewall rule '$Name' failed after verification failure: $($_.Exception.Message)"
    $RunState.Run.Errors.Add($message)
    $null = Add-Finding -FindingList $RunState.Findings -Code 'Firewall-RuleCleanupFailed' -Severity 'High' -Message $message -Extra @{ RuleName = $Name; Direction = $Direction; Action = $Action }
    return $false
  }
}

function Invoke-NewOrReplaceRule {
  param($Data, [hashtable]$RunState)
  try { $existingRules = @(Get-NetFirewallRule -Name $Data.Name -ErrorAction SilentlyContinue | Where-Object { $null -ne $_ }) } catch { $existingRules = @() }
  if ($existingRules.Count -gt 0) { $message = "Firewall rule '$($Data.Name)' already exists; refusing to replace owner-unknown rule."; $RunState.Run.Errors.Add($message); $null = Add-Finding -FindingList $RunState.Findings -Code 'Firewall-RuleCollision' -Severity 'High' -Message $message -Extra @{ RuleName = $Data.Name }; return $false }
  # Keep the caller-scoped value available to native-command test doubles.
  $displayName = [string]$Data.DisplayName
  $params = Get-NewKillSwitchFirewallRuleParameters -Data $Data
  $params.DisplayName = $displayName
  try {
    New-NetFirewallRule @params -ErrorAction Stop | Out-Null
  }
  catch { $message = "Firewall rule '$($Data.Name)' creation failed: $($_.Exception.Message)"; $RunState.Run.Errors.Add($message); $null = Add-Finding -FindingList $RunState.Findings -Code 'Firewall-RuleCreateFailed' -Severity 'High' -Message $message -Extra @{ RuleName = $Data.Name; Direction = $Data.Direction; Action = $Data.Action }; return $false }
  $verificationError = $null
  try { $createdRules = @(Get-NetFirewallRule -Name $Data.Name -ErrorAction Stop | Where-Object { $null -ne $_ }) } catch { $createdRules = @(); $verificationError = $_.Exception.Message }
  $verifiedRules = @($createdRules | Where-Object {
      Test-CreatedKillSwitchFirewallRule -Rule $_ -Name $Data.Name -Direction $Data.Direction -Action $Data.Action
    })
  if (Test-KillSwitchRuleVerificationFailed -ErrorText $verificationError -CreatedRules $createdRules -VerifiedRules $verifiedRules) {
    $message = Get-KillSwitchRuleVerificationMessage -Name $Data.Name -ErrorText $verificationError
    $RunState.Run.Errors.Add($message)
    $null = Add-Finding -FindingList $RunState.Findings -Code 'Firewall-RuleCreateFailed' -Severity 'High' -Message $message -Extra @{ RuleName = $Data.Name; Direction = $Data.Direction; Action = $Data.Action; VerificationError = $verificationError }
    [void](Remove-ExactJustCreatedFirewallRule -Name $Data.Name -Direction $Data.Direction -Action $Data.Action -RunState $RunState)
    return $false
  }
  return $true
}

function Get-KillSwitchRuleVerificationMessage {
  param([string]$Name, [AllowNull()][string]$ErrorText)
  if ($ErrorText) { return "Firewall rule '$Name' post-create verification query failed: $ErrorText" }
  return "Firewall rule '$Name' was not found, was not enabled, or did not match requested settings after creation."
}

function Test-KillSwitchRuleVerificationFailed {
  param([AllowNull()][string]$ErrorText, [object[]]$CreatedRules, [object[]]$VerifiedRules)
  if ($ErrorText) { return $true }
  if ($CreatedRules.Count -ne 1) { return $true }
  return ($VerifiedRules.Count -ne 1)
}

function Test-CreatedKillSwitchFirewallRule {
  param($Rule, [string]$Name, [string]$Direction, [string]$Action)
  if ([string]$Rule.Name -ne $Name) { return $false }
  if ([string]$Rule.Enabled -ne 'True') { return $false }
  if ([string]$Rule.Direction -ne $Direction) { return $false }
  return ([string]$Rule.Action -eq $Action)
}

function Get-NewKillSwitchFirewallRuleParameters {
  param($Data)
  $params = @{
    Name = $Data.Name
    DisplayName = $Data.DisplayName
    Direction = $Data.Direction
    Action = $Data.Action
    Profile = 'Any'
    Enabled = 'True'
    Description = $Data.Description
  }
  if ($Data.RemoteAddress -and $Data.RemoteAddress.Count -gt 0) { $params.RemoteAddress = $Data.RemoteAddress }
  if ($Data.Protocol -ne 'Any') { $params.Protocol = $Data.Protocol }
  if (@($Data.LocalPort).Count -gt 0) { $params.LocalPort = $Data.LocalPort }
  return $params
}

function New-KillSwitchFirewallRuleData {
  param(
    [string]$Name,
    [string]$DisplayName,
    [ValidateSet('Inbound', 'Outbound')][string]$Direction,
    [ValidateSet('Block', 'Allow')][string]$Action,
    [string[]]$RemoteAddress = @(),
    [ValidateSet('TCP', 'UDP', 'Any')][string]$Protocol = 'Any',
    [string[]]$LocalPort = @(),
    [string]$Description = ''
  )
  return [pscustomobject]@{
    Name = $Name
    DisplayName = $DisplayName
    Direction = $Direction
    Action = $Action
    RemoteAddress = $RemoteAddress
    Protocol = $Protocol
    LocalPort = $LocalPort
    Description = $Description
  }
}

function Test-ManagedRuleIdentityFieldsInvalid {
  param($Rule)
  return [bool]((($null -eq $Rule) -or (@($Rule.PSObject.Properties | ForEach-Object { $_.Name }).Count -ne 3)) -or @($Rule.PSObject.Properties.Name | Where-Object { @('Name','Direction','Action') -notcontains $_ }).Count -ne 0)
}

function Assert-ManagedFirewallRules {
  param([Parameter(Mandatory=$true)][object[]]$Rules)
  if ($Rules.Count -lt 1 -or $Rules.Count -gt 5) { throw 'Managed rule identities must contain between one and five rules.' }
  $seen = @{}
  foreach ($rule in $Rules) {
    Assert-ManagedFirewallRuleIdentity -Rule $rule
    if ($seen.ContainsKey($rule.Name)) { throw 'Managed rule identity has an invalid or duplicate name.' }
    $seen[$rule.Name] = $true
  }
}

function Assert-ManagedFirewallRuleIdentity {
  param([Parameter(Mandatory=$true)][AllowNull()]$Rule)
  if (Test-ManagedRuleIdentityFieldsInvalid -Rule $Rule) { throw 'Managed rule identity contains missing or unexpected fields.' }
  if ($Rule.Name -isnot [string] -or $Rule.Name -notmatch '^[A-Za-z0-9_-]{1,256}$') { throw 'Managed rule identity has an invalid or duplicate name.' }
  if ($Rule.Direction -notin 'Inbound', 'Outbound' -or $Rule.Action -notin 'Allow', 'Block') { throw 'Managed rule identity has an invalid direction or action.' }
}

function Remove-ExactManagedFirewallRules {
  param([Parameter(Mandatory=$true)][object[]]$Rules)
  foreach ($managedRule in $Rules) {
    $existingRules = @(Get-NetFirewallRule -Name $managedRule.Name -ErrorAction SilentlyContinue | Where-Object { $null -ne $_ })
    $ownedRules = @($existingRules | Where-Object {
        [string]$_.Name -eq [string]$managedRule.Name -and
        [string]$_.Direction -eq [string]$managedRule.Direction -and
        [string]$_.Action -eq [string]$managedRule.Action
      })
    if ($ownedRules.Count -ne $existingRules.Count) {
      throw "Firewall rule identity mismatch for '$($managedRule.Name)'; refusing removal."
    }
    if ($ownedRules.Count -gt 0) { $ownedRules | Remove-NetFirewallRule -ErrorAction Stop }
  }
}
