<#
.SYNOPSIS
Compares and repairs firewall profiles and rules for the firewall baseline.

.DESCRIPTION
Every change is read back. A result is "Changed" only when the wanted value is
really in place, and it keeps the previous values for a way back.
#>

function Get-FirewallDesiredProfile {
  # GpoBoolean parameters accept text only, not Boolean values.
  param([Parameter(Mandatory)]$Definition)
  $desired = [ordered]@{
    Enabled               = [string](Get-ObjProp -Object $Definition -Name 'Enabled' -Default $true)
    DefaultInboundAction  = [string](Get-ObjProp -Object $Definition -Name 'DefaultInbound' -Default 'Block')
    DefaultOutboundAction = [string](Get-ObjProp -Object $Definition -Name 'DefaultOutbound' -Default 'Allow')
    NotifyOnListen        = [string](Get-ObjProp -Object $Definition -Name 'NotifyOnListen' -Default $false)
  }
  $optional = @{ LogBlocked = 'LogDropped'; LogAllowed = 'LogAllowed'; LogMaxSizeKilobytes = 'LogMaxSizeKB'; LogFileName = 'LogFile' }
  foreach ($name in 'LogBlocked', 'LogAllowed', 'LogMaxSizeKilobytes', 'LogFileName') {
    $value = Get-ObjProp -Object $Definition -Name $optional[$name] -Default $null
    if (-not [string]::IsNullOrWhiteSpace([string]$value)) { $desired[$name] = [string]$value }
  }
  return $desired
}

function Get-FirewallProfileDifference {
  param([Parameter(Mandatory)]$Actual, [Parameter(Mandatory)]$Desired)
  foreach ($name in $Desired.Keys) {
    $have = [string](Get-ObjProp -Object $Actual -Name $name -Default '')
    if ((Expand-EnvPath $have) -ne (Expand-EnvPath $Desired[$name])) { [pscustomobject]@{ Setting = $name; Previous = $have; Desired = $Desired[$name] } }
  }
}

function Update-FirewallProfile {
  param([Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)]$Definition, [bool]$Apply, $DecisionContext)

  $item = @{ Category = 'Profile'; Target = $Name }
  try {
    $desired = Get-FirewallDesiredProfile -Definition $Definition
    $difference = @(Get-FirewallProfileDifference -Actual (Get-NetFirewallProfile -Name $Name -ErrorAction Stop) -Desired $desired)
    if ($difference.Count -eq 0) { return Get-ResultItem @item -Status OK -Message 'Profile matches baseline' }
    Get-ResultItem @item -Status Drift -Message 'Profile drift detected' -Detail (($difference | ForEach-Object { "$($_.Setting)=$($_.Previous) != $($_.Desired)" }) -join '; ')
    if (-not $Apply) { return }
    if (-not $DecisionContext.ShouldProcess("FirewallProfile/$Name", 'Set ' + (($difference | ForEach-Object { "$($_.Setting)=$($_.Desired)" }) -join ', '))) {
      return Get-ResultItem @item -Status Note -Message 'Remediation skipped by ShouldProcess'
    }
    $change = @{}
    foreach ($d in $difference) { $change[$d.Setting] = $d.Desired }
    Set-NetFirewallProfile -Name $Name @change -ErrorAction Stop
    $left = @(Get-FirewallProfileDifference -Actual (Get-NetFirewallProfile -Name $Name -ErrorAction Stop) -Desired $desired)
    if ($left.Count -gt 0) { throw "These settings did not take effect: $($left.Setting -join ', ')" }
    Get-ResultItem @item -Status Changed -Message 'Profile remediated' -Previous $difference
  } catch {
    Get-ResultItem @item -Status Error -Message 'Profile check or remediation failed' -Detail $_.Exception.Message
  }
}

function Update-InboundRulesByName {
  param([AllowEmptyCollection()][string[]]$Patterns, [Parameter(Mandatory)][string]$PolicyStore, [bool]$Apply, $DecisionContext)

  if ($Patterns.Count -eq 0) { return }
  try { $enabled = @(Get-NetFirewallRule -PolicyStore $PolicyStore -Direction Inbound -ErrorAction Stop | Where-Object { [string]$_.Enabled -eq 'True' -and [string]$_.Action -ne 'Block' }) }
  catch { return Get-ResultItem -Category InboundRuleDisable -Target 'InboundRules' -Status Error -Message 'Inbound rule enumeration failed' -Detail $_.Exception.Message }
  $count = 0
  foreach ($rule in $enabled) {
    $pattern = $Patterns | Where-Object { Test-FirewallRuleNameMatch -Rule $rule -Pattern $_ } | Select-Object -First 1
    if (-not $pattern) { continue }
    $count++
    Disable-InboundFirewallRule -Rule $rule -Pattern $pattern -PolicyStore $PolicyStore -Apply $Apply -DecisionContext $DecisionContext
  }
  if ($count -eq 0) { Get-ResultItem -Category InboundRuleDisable -Target 'InboundRules' -Status OK -Message 'No matching enabled inbound rules found' }
}

function Disable-InboundFirewallRule {
  param($Rule, [string]$Pattern, [string]$PolicyStore, [bool]$Apply, $DecisionContext)

  $item = @{ Category = 'InboundRuleDisable'; Target = $Pattern; Name = $Rule.Name; DisplayName = $Rule.DisplayName }
  Get-ResultItem @item -Status Drift -Message 'Inbound rule enabled'
  if (-not $Apply) { return }
  if (-not $DecisionContext.ShouldProcess("FirewallRule/$($Rule.Name)", 'Disable inbound rule')) { return Get-ResultItem @item -Status Note -Message 'Remediation skipped by ShouldProcess' }
  try {
    Set-NetFirewallRule -PolicyStore $PolicyStore -Name $Rule.Name -Enabled 'False' -ErrorAction Stop
    if ([string](Get-NetFirewallRule -PolicyStore $PolicyStore -Name $Rule.Name -ErrorAction Stop).Enabled -ne 'False') { throw 'The rule is still enabled.' }
    Get-ResultItem @item -Status Changed -Message 'Inbound rule disabled' -Previous 'Enabled=True'
  } catch {
    Get-ResultItem @item -Status Error -Message 'Disable failed' -Detail $_.Exception.Message
  }
}

function Find-BaselineFirewallRule {
  param([Parameter(Mandatory)]$Definition, [Parameter(Mandatory)][string]$PolicyStore)
  $name = [string](Get-ObjProp -Object $Definition -Name 'Name' -Default '')
  $displayName = [string](Get-ObjProp -Object $Definition -Name 'DisplayName' -Default '')
  $group = [string](Get-ObjProp -Object $Definition -Name 'Group' -Default '')
  # One full listing: a lookup by name cannot tell "not found" from "access denied".
  $all = @(Get-NetFirewallRule -PolicyStore $PolicyStore -ErrorAction Stop)
  $found = @($all | Where-Object { $name -and $_.Name -eq $name })
  if ($found.Count -eq 0 -and $displayName) { $found = @($all | Where-Object { $_.DisplayName -eq $displayName -and (-not $group -or $_.Group -eq $group) }) }
  return $found
}

function Update-BaselineRule {
  param([Parameter(Mandatory)]$Definition, [Parameter(Mandatory)][string]$PolicyStore, [bool]$Apply, $DecisionContext)

  $id = 'Name', 'DisplayName' | ForEach-Object { Get-ObjProp -Object $Definition -Name $_ } | Where-Object { $_ } | Select-Object -First 1
  $item = @{ Category = 'EnsureRule'; Target = $id }
  try {
    $target = Get-FirewallRuleTarget -Definition $Definition
    $rules = @(Find-BaselineFirewallRule -Definition $Definition -PolicyStore $PolicyStore)
    $wanted = @{ Definition = $Definition; Target = $target; PolicyStore = $PolicyStore; Item = $item; Apply = $Apply; DecisionContext = $DecisionContext }
    if ($rules.Count -eq 0) { return Add-MissingBaselineRule @wanted }
    foreach ($rule in $rules) { Repair-BaselineRuleDrift @wanted -Rule $rule }
  } catch {
    Get-ResultItem @item -Status Error -Message 'Rule check or remediation failed' -Detail $_.Exception.Message
  }
}

function Add-MissingBaselineRule {
  param($Definition, $Target, [string]$PolicyStore, [hashtable]$Item, [bool]$Apply, $DecisionContext)

  Get-ResultItem @Item -Status Drift -Message 'Missing rule'
  if (-not $Apply) { return }
  $settings = ($Target.Keys | ForEach-Object { "$_=$($Target[$_] -join ',')" }) -join ', '
  if (-not $DecisionContext.ShouldProcess("FirewallRule/$($Item.Target)", "Create rule: $settings")) { return Get-ResultItem @Item -Status Note -Message 'Remediation skipped by ShouldProcess' }
  New-FirewallRuleFromTarget -Name ([string](Get-ObjProp -Object $Definition -Name 'Name')) -DisplayName ([string](Get-ObjProp -Object $Definition -Name 'DisplayName')) -Target $Target -PolicyStore $PolicyStore
  Confirm-BaselineRule -Definition $Definition -Target $Target -PolicyStore $PolicyStore -Item $Item -Message 'Rule created' -Previous 'absent'
}

function Repair-BaselineRuleDrift {
  param($Definition, $Target, [string]$PolicyStore, [hashtable]$Item, [bool]$Apply, $DecisionContext, $Rule)

  $difference = @(Get-FirewallRuleDifference -Rule $Rule -Target $Target)
  if ($difference.Count -eq 0) { return Get-ResultItem @Item -Status OK -Message 'Rule matches baseline' -Name $Rule.Name -DisplayName $Rule.DisplayName }
  Get-ResultItem @Item -Status Drift -Message 'Rule drift detected' -Detail ($difference.Setting -join ', ') -Name $Rule.Name -DisplayName $Rule.DisplayName
  if (-not $Apply) { return }
  $settings = ($difference | ForEach-Object { "$($_.Setting)=$($_.Desired)" }) -join ', '
  if (-not $DecisionContext.ShouldProcess("FirewallRule/$($Rule.Name)", "Set $settings")) { return Get-ResultItem @Item -Status Note -Message 'Remediation skipped by ShouldProcess' }
  Set-FirewallRuleTarget -Rule $Rule -Difference $difference -Target $Target -PolicyStore $PolicyStore
  Confirm-BaselineRule -Definition $Definition -Target $Target -PolicyStore $PolicyStore -Item $Item -Message 'Rule remediated' -Previous $difference -Name $Rule.Name
}

function Confirm-BaselineRule {
  param($Definition, $Target, [string]$PolicyStore, [hashtable]$Item, [string]$Message, $Previous, [string]$Name)
  $rule = Find-BaselineFirewallRule -Definition $Definition -PolicyStore $PolicyStore | Where-Object { -not $Name -or $_.Name -eq $Name } | Select-Object -First 1
  if ($null -eq $rule) { throw 'The rule does not exist after the change.' }
  $left = @(Get-FirewallRuleDifference -Rule $rule -Target $Target)
  if ($left.Count -gt 0) { throw "These settings did not take effect: $($left.Setting -join ', ')" }
  return Get-ResultItem @Item -Status Changed -Message $Message -Name $rule.Name -DisplayName $rule.DisplayName -Previous $Previous
}

function Add-FirewallFindings {
  # A drift is resolved only by the change that directly follows it.
  param([Parameter(Mandatory)][AllowEmptyCollection()]$Results, [Parameter(Mandatory)][AllowEmptyCollection()]$FindingList)

  $drift = @{
    Profile = 'FW-Profile-Drift', 'Firewall profile drift'
    InboundRuleDisable = 'FW-InboundRule-Enabled', 'Risky inbound rule enabled'
    EnsureRule = 'FW-EnsureRule-Drift', 'Required firewall rule drift/missing'
  }
  $open = $null
  foreach ($r in $Results) {
    if ($r.Status -eq 'Drift') {
      $label = if ($r.DisplayName) { $r.DisplayName } else { $r.Target }
      Add-Finding -FindingList $FindingList -Code $drift[$r.Category][0] -Severity 'Medium' -Message "$($drift[$r.Category][1]): $label" -Extra @{ Target = $r.Target; Name = $r.Name; DisplayName = $r.DisplayName; Detail = $r.Detail }
      $open = $FindingList[$FindingList.Count - 1]
    } elseif ($r.Status -eq 'Changed') { $open | Add-Member -NotePropertyName Resolved -NotePropertyValue $true -Force }
    elseif ($r.Status -eq 'Error') { Add-Finding -FindingList $FindingList -Code 'FW-CheckFailed' -Severity 'High' -Message "$($r.Category)/$($r.Target): $($r.Message)" -Extra @{ Target = $r.Target; Detail = $r.Detail } }
  }
}
