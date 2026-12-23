<#
.SYNOPSIS
  Compares and changes local firewall rules for the capabilities that manage them.
.DESCRIPTION
  A target is an ordered dictionary with the parameter names of New- and Set-NetFirewallRule. All
  comparisons read the rule and its filters; a filter that cannot be read stops the comparison.
#>
Set-StrictMode -Version Latest
Microsoft.PowerShell.Core\Import-Module ([System.IO.Path]::Combine($PSScriptRoot, 'Common.psm1')) -DisableNameChecking

# Built-in groups by resource ID, because display names depend on the Windows language.
$script:FirewallBuiltInGroups = [ordered]@{
  'Remote Desktop'             = @('@FirewallAPI.dll,-28752')
  'Remote Assistance'          = @('@FirewallAPI.dll,-33002')
  'File and Printer Sharing'   = @('@FirewallAPI.dll,-28502')
  'Windows Remote Management'  = @('@FirewallAPI.dll,-30267', '@FirewallAPI.dll,-30252')
}

<#
.SYNOPSIS
  Tests whether a rule has a matching display name or belongs to a matching built-in group.
.PARAMETER Rule
  Rule as returned by Get-NetFirewallRule.
.PARAMETER Pattern
  English name or wildcard pattern, for example "Remote Desktop*".
#>
function Test-FirewallRuleNameMatch {
  [CmdletBinding()]
  [OutputType([bool])]
  param([Parameter(Mandatory)]$Rule, [Parameter(Mandatory)][string]$Pattern)
  if ([string]$Rule.DisplayName -like $Pattern) { return $true }
  $group = [string](Get-OptionalProperty -Object $Rule -Name 'Group' -Default '')
  return @($script:FirewallBuiltInGroups.Keys | Where-Object { $_ -like $Pattern -and $script:FirewallBuiltInGroups[$_] -contains $group }).Count -gt 0
}

<#
.SYNOPSIS
  Turns a firewall rule value into comparable text.
.DESCRIPTION
  Windows returns lists, "Domain, Private", or a subnet mask where a catalog holds an array or a
  prefix length. Order, spaces, and notation do not matter afterwards. No value means Any.
.PARAMETER Kind
  Profile, Port, or Address.
.PARAMETER Value
  Text or list, as read from Windows or from a catalog.
#>
function ConvertTo-FirewallComparisonText {
  [CmdletBinding()]
  [OutputType([string])]
  param(
    [Parameter(Mandatory)][ValidateSet('Profile', 'Port', 'Address')][string]$Kind,
    [AllowNull()]$Value
  )

  $items = @($Value | Where-Object { $null -ne $_ } | ForEach-Object { ([string]$_) -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
  if ($Kind -eq 'Address') { $items = @($items | ForEach-Object { ConvertTo-FirewallAddressText -Address $_ }) }
  $items = @($items | Sort-Object -Unique)
  if ($items.Count -eq 0 -or $items -contains 'Any') { return 'any' }
  if ($Kind -eq 'Profile' -and $items.Count -eq 3) { return 'any' }
  return ($items -join ',').ToLowerInvariant()
}

function ConvertTo-FirewallAddressText {
  param([Parameter(Mandatory)][string]$Address)

  $parts = $Address -split '/'
  $ip = $null
  if ($parts.Count -gt 2 -or -not [Net.IPAddress]::TryParse($parts[0], [ref]$ip)) { return $Address }
  $bytes = $ip.GetAddressBytes()
  $prefix = 8 * $bytes.Length
  if ($parts.Count -eq 2) { $prefix = ConvertTo-FirewallPrefixLength -Text $parts[1] }
  if ($null -eq $prefix) { return $Address }
  if ($prefix -ge 8 * $bytes.Length) { return $ip.ToString() }
  for ($i = 0; $i -lt $bytes.Length; $i++) {
    $keep = [Math]::Max(0, [Math]::Min(8, $prefix - 8 * $i))
    $bytes[$i] = $bytes[$i] -band (256 - [Math]::Pow(2, 8 - $keep))
  }
  return '{0}/{1}' -f [Net.IPAddress]::new($bytes), $prefix
}

function ConvertTo-FirewallPrefixLength {
  # Accepts a number or a subnet mask. $null means that the text is neither.
  param([Parameter(Mandatory)][AllowEmptyString()][string]$Text)

  $prefix = 0
  if ([int]::TryParse($Text, [ref]$prefix)) { return $prefix }
  $mask = $null
  if (-not [Net.IPAddress]::TryParse($Text, [ref]$mask)) { return $null }
  return @(($mask.GetAddressBytes() | ForEach-Object { [Convert]::ToString($_, 2).PadLeft(8, '0') }) -join '' -split '' | Where-Object { $_ -eq '1' }).Count
}

<#
.SYNOPSIS
  Turns a rule definition into the wanted values under their parameter names.
.PARAMETER Definition
  Object or dictionary with Direction, Action, Profile, Protocol, ports, addresses, and so on.
#>
function Get-FirewallRuleTarget {
  [CmdletBinding()]
  param([Parameter(Mandatory)]$Definition)

  if ($Definition -is [System.Collections.IDictionary]) { $Definition = [pscustomobject]$Definition }
  $target = [ordered]@{ Enabled = [string](Get-OptionalProperty -Object $Definition -Name 'Enabled' -Default $true) }
  foreach ($name in 'Direction', 'Action', 'Profile', 'Protocol', 'LocalPort', 'RemotePort', 'LocalAddress', 'RemoteAddress', 'Program', 'Service', 'Group', 'Description') {
    $value = @((Get-OptionalProperty -Object $Definition -Name $name -Default @()) | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) } | ForEach-Object { [string]$_ })
    if ($value.Count -gt 0) { $target[$name] = $value }
  }
  return $target
}

function Get-FirewallRuleActual {
  # A filter that cannot be read stops the comparison; it must not look like a match.
  param([Parameter(Mandatory)]$Rule)
  $port = $Rule | Get-NetFirewallPortFilter -ErrorAction Stop
  $address = $Rule | Get-NetFirewallAddressFilter -ErrorAction Stop
  $program = $Rule | Get-NetFirewallApplicationFilter -ErrorAction Stop
  $service = $Rule | Get-NetFirewallServiceFilter -ErrorAction Stop
  if ($null -eq $port -or $null -eq $address -or $null -eq $program -or $null -eq $service) { throw 'A filter of the rule could not be read.' }
  return @{
    Enabled = $Rule.Enabled; Direction = $Rule.Direction; Action = $Rule.Action; Profile = $Rule.Profile
    Group = Get-OptionalProperty -Object $Rule -Name 'Group'; Description = Get-OptionalProperty -Object $Rule -Name 'Description'
    Protocol = $port.Protocol; LocalPort = $port.LocalPort; RemotePort = $port.RemotePort
    LocalAddress = $address.LocalAddress; RemoteAddress = $address.RemoteAddress
    Program = $program.Program; Service = $service.Service
  }
}

function ConvertTo-FirewallRuleText {
  param([Parameter(Mandatory)][string]$Setting, [AllowNull()]$Value)
  switch -Regex ($Setting) {
    '^Profile$' { return ConvertTo-FirewallComparisonText -Kind Profile -Value $Value }
    'Port$' { return ConvertTo-FirewallComparisonText -Kind Port -Value $Value }
    'Address$' { return ConvertTo-FirewallComparisonText -Kind Address -Value $Value }
    '^Program$' { return [Environment]::ExpandEnvironmentVariables([string]$Value) }
    '^Protocol$' { return ([string]$Value) -replace '^6$', 'TCP' -replace '^17$', 'UDP' }
    default { return [string]$Value }
  }
}

<#
.SYNOPSIS
  Lists the settings in which a rule differs from its target.
.PARAMETER Rule
  Rule as returned by Get-NetFirewallRule.
.PARAMETER Target
  Result of Get-FirewallRuleTarget.
#>
function Get-FirewallRuleDifference {
  [CmdletBinding()]
  param([Parameter(Mandatory)]$Rule, [Parameter(Mandatory)]$Target)
  $actual = Get-FirewallRuleActual -Rule $Rule
  foreach ($name in $Target.Keys) {
    $have = ConvertTo-FirewallRuleText -Setting $name -Value $actual[$name]
    if ($have -ne (ConvertTo-FirewallRuleText -Setting $name -Value $Target[$name])) { [pscustomobject]@{ Setting = $name; Previous = $have; Desired = $Target[$name] -join ',' } }
  }
}

<#
.SYNOPSIS
  Changes the differing settings of an existing rule.
.PARAMETER Rule
  Rule as returned by Get-NetFirewallRule.
.PARAMETER Difference
  Result of Get-FirewallRuleDifference.
.PARAMETER Target
  Result of Get-FirewallRuleTarget.
.PARAMETER PolicyStore
  Policy store of the rule.
#>
function Set-FirewallRuleTarget {
  [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'The capability asks before it calls this function.')]
  [CmdletBinding()]
  param([Parameter(Mandatory)]$Rule, [Parameter(Mandatory)][object[]]$Difference, [Parameter(Mandatory)]$Target, [Parameter(Mandatory)][string]$PolicyStore)
  $change = Get-FirewallRuleChange -Difference $Difference -Target $Target
  # -Group selects rules, so the group is set on the object.
  if ($change.ContainsKey('Group')) {
    $Rule.Group = [string]$change.Group
    $change.Remove('Group')
    Set-NetFirewallRule -InputObject $Rule -ErrorAction Stop
  }
  foreach ($single in 'Enabled', 'Direction', 'Action', 'Protocol', 'Program', 'Service', 'Description') { if ($change.ContainsKey($single)) { $change[$single] = [string]$change[$single] } }
  if ($change.Count -gt 0) { Set-NetFirewallRule -PolicyStore $PolicyStore -Name $Rule.Name @change -ErrorAction Stop }
}

function Get-FirewallRuleChange {
  param([Parameter(Mandatory)][object[]]$Difference, [Parameter(Mandatory)]$Target)

  $change = @{}
  foreach ($d in $Difference) { $change[$d.Setting] = $Target[$d.Setting] }
  # Ports are valid only together with their protocol.
  if (($change.ContainsKey('LocalPort') -or $change.ContainsKey('RemotePort')) -and $Target.Contains('Protocol')) { $change.Protocol = $Target.Protocol }
  return $change
}

<#
.SYNOPSIS
  Creates a rule from its target.
.PARAMETER Name
  Rule name. A new identifier is used when it is empty.
.PARAMETER DisplayName
  Display name. The rule name is used when it is empty.
.PARAMETER Target
  Result of Get-FirewallRuleTarget.
.PARAMETER PolicyStore
  Policy store for the rule.
#>
function New-FirewallRuleFromTarget {
  [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'The capability asks before it calls this function.')]
  [CmdletBinding()]
  param([AllowEmptyString()][string]$Name, [AllowEmptyString()][string]$DisplayName, [Parameter(Mandatory)]$Target, [Parameter(Mandatory)][string]$PolicyStore)

  $new = @{ PolicyStore = $PolicyStore; ErrorAction = 'Stop'; DisplayName = $(if ($DisplayName) { $DisplayName } else { $Name }) }
  if ($Name) { $new.Name = $Name }
  foreach ($key in $Target.Keys) { $new[$key] = if ($Target[$key] -is [array] -and $Target[$key].Count -eq 1) { $Target[$key][0] } else { $Target[$key] } }
  New-NetFirewallRule @new | Out-Null
}

Export-ModuleMember -Function Test-FirewallRuleNameMatch,ConvertTo-FirewallComparisonText,Get-FirewallRuleTarget,Get-FirewallRuleDifference,Set-FirewallRuleTarget,New-FirewallRuleFromTarget
