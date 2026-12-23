<#
.SYNOPSIS
Data and catalog helpers for the firewall baseline script.

.DESCRIPTION
Reads and validates the catalog, fills omitted sections, and creates result
records without invoking firewall cmdlets.
#>

function Expand-EnvPath {
  [CmdletBinding()]
  param([AllowNull()][string]$Path)
  if ([string]::IsNullOrWhiteSpace($Path)) { return $Path }
  [Environment]::ExpandEnvironmentVariables($Path)
}

function Get-ObjProp {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)]$Object,
    [Parameter(Mandatory)][string]$Name,
    $Default = $null
  )
  if ($null -eq $Object) { return $Default }
  if ($Object -is [System.Collections.IDictionary]) {
    if ($Object.Contains($Name)) { return $Object[$Name] }
    return $Default
  }
  $property = $Object.PSObject.Properties[$Name]
  if ($property) { return $property.Value }
  $Default
}

function Get-ResultItem {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)][ValidateSet('Profile','InboundRuleDisable','EnsureRule','Catalog','Runtime')][string]$Category,
    [Parameter(Mandatory)][string]$Target,
    [Parameter(Mandatory)][ValidateSet('OK','Drift','Changed','Error','Note')][string]$Status,
    [string]$Message,
    [string]$Detail,
    [string]$Name,
    [string]$DisplayName,
    $Previous
  )
  [pscustomobject]@{
    Time        = (Get-Date).ToString('s')
    Category    = $Category
    Target      = $Target
    Status      = $Status
    Message     = $Message
    Detail      = $Detail
    Name        = $Name
    DisplayName = $DisplayName
    Previous    = $Previous
  }
}

function Get-EffectiveCatalog {
  # Throws when a supplied file cannot be used; the defaults would change something else than requested.
  [CmdletBinding()]
  param(
    [AllowNull()][string]$CatalogPath,
    [AllowNull()][string]$ConfigPath,
    [Parameter(Mandatory)]$DefaultCatalog
  )
  $catalog = Read-RequiredJsonFile -Path $CatalogPath -Label 'Firewall catalog'
  if ($null -eq $catalog) { $catalog = Read-ConfiguredCatalog -ConfigPath $ConfigPath -Section 'Firewall' }
  if ($null -eq $catalog) { return $DefaultCatalog }
  Assert-FirewallCatalog -Catalog $catalog
  return $catalog
}

function Assert-FirewallCatalogKeys {
  param($Object, [string[]]$Allowed, [string]$Where)
  if ($Object -isnot [System.Management.Automation.PSCustomObject]) { throw "Firewall catalog: $Where must be an object." }
  $unknown = @($Object.PSObject.Properties | ForEach-Object { $_.Name } | Where-Object { $_ -notin $Allowed -and $_ -notlike '_*' })
  if ($unknown.Count -gt 0) { throw "Firewall catalog: $Where has unknown settings: $($unknown -join ', ')." }
}

function Assert-FirewallCatalogValue {
  param($Object, [string]$Name, [object[]]$Allowed, [string]$Where, [switch]$Required)
  $value = Get-ObjProp -Object $Object -Name $Name -Default $null
  if ($null -eq $value) { if ($Required) { throw "Firewall catalog: $Where.$Name is missing." }; return }
  if (@($value | Where-Object { $Allowed -notcontains [string]$_ }).Count -gt 0) { throw "Firewall catalog: $Where.$Name has the unknown value '$($value -join ', ')'. Allowed: $($Allowed -join ', ')." }
}

function Assert-FirewallProfileDefinition {
  param([string]$Name, $Definition)
  $where = "Profiles.$Name"
  Assert-FirewallCatalogKeys -Object $Definition -Where $where -Allowed 'Enabled', 'DefaultInbound', 'DefaultOutbound', 'NotifyOnListen', 'LogDropped', 'LogAllowed', 'LogMaxSizeKB', 'LogFile'
  foreach ($flag in 'Enabled', 'NotifyOnListen', 'LogDropped', 'LogAllowed') { Assert-FirewallCatalogValue -Object $Definition -Name $flag -Allowed 'True', 'False' -Where $where }
  foreach ($action in 'DefaultInbound', 'DefaultOutbound') { Assert-FirewallCatalogValue -Object $Definition -Name $action -Allowed 'Allow', 'Block', 'NotConfigured' -Where $where }
  $size = 0
  $value = Get-ObjProp -Object $Definition -Name 'LogMaxSizeKB' -Default 1
  if (-not [int]::TryParse([string]$value, [ref]$size) -or $size -lt 1 -or $size -gt 32767) { throw "Firewall catalog: $where.LogMaxSizeKB must be a number from 1 through 32767." }
}

function Assert-FirewallRuleDefinition {
  param([int]$Index, $Definition)
  $where = "EnsureRules[$Index]"
  Assert-FirewallCatalogKeys -Object $Definition -Where $where -Allowed 'Name', 'DisplayName', 'Group', 'Direction', 'Action', 'Protocol', 'LocalPort', 'RemotePort', 'LocalAddress', 'RemoteAddress', 'Program', 'Service', 'Profile', 'Enabled', 'Description'
  if (-not (Get-ObjProp -Object $Definition -Name 'Name') -and -not (Get-ObjProp -Object $Definition -Name 'DisplayName')) { throw "Firewall catalog: $where needs Name or DisplayName." }
  Assert-FirewallCatalogValue -Object $Definition -Name 'Direction' -Allowed 'Inbound', 'Outbound' -Where $where -Required
  Assert-FirewallCatalogValue -Object $Definition -Name 'Action' -Allowed 'Allow', 'Block' -Where $where -Required
  Assert-FirewallCatalogValue -Object $Definition -Name 'Enabled' -Allowed 'True', 'False' -Where $where
  Assert-FirewallCatalogValue -Object $Definition -Name 'Profile' -Allowed 'Any', 'Domain', 'Private', 'Public' -Where $where
}

function Assert-FirewallCatalog {
  param($Catalog)
  Assert-FirewallCatalogKeys -Object $Catalog -Where 'the top level' -Allowed 'Profiles', 'DisableInboundByNameLike', 'EnsureRules'
  $profiles = Get-ObjProp -Object $Catalog -Name 'Profiles'
  if ($null -ne $profiles) {
    Assert-FirewallCatalogKeys -Object $profiles -Where 'Profiles' -Allowed 'Domain', 'Private', 'Public'
    foreach ($p in $profiles.PSObject.Properties) { Assert-FirewallProfileDefinition -Name $p.Name -Definition $p.Value }
  }
  if (@((Get-ObjProp -Object $Catalog -Name 'DisableInboundByNameLike' -Default @()) | Where-Object { $_ -isnot [string] -or [string]::IsNullOrWhiteSpace($_) -or $_ -match '^[*?]+$' }).Count -gt 0) {
    throw 'Firewall catalog: DisableInboundByNameLike must hold rule names or patterns, and no pattern that matches every rule.'
  }
  $index = 0
  foreach ($rule in @(Get-ObjProp -Object $Catalog -Name 'EnsureRules' -Default @())) { Assert-FirewallRuleDefinition -Index $index -Definition $rule; $index++ }
}

function Ensure-CatalogDefaults {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)]$Catalog,
    [Parameter(Mandatory)]$DefaultCatalog
  )
  $profiles = Get-ObjProp -Object $Catalog -Name 'Profiles' -Default $null
  if (-not $profiles) {
    $Catalog | Add-Member -NotePropertyName Profiles -NotePropertyValue $DefaultCatalog.Profiles -Force
    $profiles = $Catalog.Profiles
  }
  foreach ($name in @('Domain','Private','Public')) {
    if (-not (Get-ObjProp -Object $profiles -Name $name -Default $null)) {
      $profiles | Add-Member -NotePropertyName $name -NotePropertyValue (Get-ObjProp -Object $DefaultCatalog.Profiles -Name $name) -Force
    }
  }
  if ($null -eq (Get-ObjProp -Object $Catalog -Name 'DisableInboundByNameLike' -Default $null)) {
    $Catalog | Add-Member -NotePropertyName DisableInboundByNameLike -NotePropertyValue @() -Force
  }
  if ($null -eq (Get-ObjProp -Object $Catalog -Name 'EnsureRules' -Default $null)) {
    $Catalog | Add-Member -NotePropertyName EnsureRules -NotePropertyValue @() -Force
  }
  $Catalog
}

. (Join-Path $PSScriptRoot '18-Firewall-Baseline.rules.ps1')
