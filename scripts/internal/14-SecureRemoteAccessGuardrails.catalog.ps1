<#
.SYNOPSIS
Loads and validates the remote access catalog.
.DESCRIPTION
A supplied file must be usable and may hold only known settings. Settings that
a section leaves out take the built-in value; a section that is left out is not
checked, so that a catalog never switches off remote access by omission.
#>

function Get-DefaultCatalog {
  return [pscustomobject]@{
    RDP = [pscustomobject]@{
      Enable = $false; Port = 3389; Profiles = @('Domain'); RemoteAddresses = @('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16'); AllowUDP = $false
      NLA = $true; SecurityLayer = 'TLS'; MinEncryptionLevel = 'High'; RestrictedAdmin = $true; DisablePasswordSaving = $true
      EnforceGroupMembership = $false; AllowedGroups = @(); ExactMembership = $true
    }
    RemoteAssistance = [pscustomobject]@{ AllowSolicited = $false; AllowUnsolicited = $false; Helpers = @(); TicketMaxLifetimeMinutes = 60 }
  }
}

function Get-RemoteAccessSettingRule {
  # Kind of value for every known setting.
  return @{
    RDP = @{
      Enable = 'Flag'; Port = 'Port'; Profiles = 'Profiles'; RemoteAddresses = 'Addresses'; AllowUDP = 'Flag'; NLA = 'Flag'; SecurityLayer = 'SecurityLayer'
      MinEncryptionLevel = 'Encryption'; RestrictedAdmin = 'Flag'; DisablePasswordSaving = 'Flag'; EnforceGroupMembership = 'Flag'; AllowedGroups = 'Names'; ExactMembership = 'Flag'
    }
    RemoteAssistance = @{ AllowSolicited = 'Flag'; AllowUnsolicited = 'Flag'; Helpers = 'Names'; TicketMaxLifetimeMinutes = 'Minutes' }
  }
}

function Test-RemoteAccessAddress {
  param([AllowNull()]$Value)
  if ($Value -isnot [string]) { return $false }
  if ($Value -in 'LocalSubnet', 'LocalSubnet4', 'LocalSubnet6') { return $true }
  $parts = $Value -split '[/-]', 2
  $ip = $null
  if (-not [Net.IPAddress]::TryParse($parts[0], [ref]$ip)) { return $false }
  if ($parts.Count -eq 1) { return $true }
  return Test-RemoteAccessAddressEnd -Text $parts[1] -IsPrefix $Value.Contains('/') -BitCount (8 * $ip.GetAddressBytes().Length)
}

function Test-RemoteAccessAddressEnd {
  # The part after "/" (prefix length or mask) or after "-" (last address).
  param([AllowEmptyString()][string]$Text, [bool]$IsPrefix, [int]$BitCount)
  $length = 0
  if ($IsPrefix -and [int]::TryParse($Text, [ref]$length)) { return $length -ge 1 -and $length -le $BitCount }
  $ip = $null
  return [Net.IPAddress]::TryParse($Text, [ref]$ip)
}

function Test-RemoteAccessNumber {
  param([AllowNull()]$Value, [int]$Maximum)
  return ($Value -is [int] -or $Value -is [long]) -and $Value -ge 1 -and $Value -le $Maximum
}

function Test-RemoteAccessList {
  param([AllowNull()]$Value, [string[]]$Allowed)
  $items = @($Value)
  if (@($items | Where-Object { $_ -isnot [string] -or [string]::IsNullOrWhiteSpace($_) }).Count -gt 0) { return $false }
  return -not $Allowed -or ($items.Count -gt 0 -and @($items | Where-Object { $_ -notin $Allowed }).Count -eq 0)
}

function Test-RemoteAccessAddressList {
  param([AllowNull()]$Value)
  return @($Value).Count -gt 0 -and @(@($Value) | Where-Object { -not (Test-RemoteAccessAddress -Value $_) }).Count -eq 0
}

function Test-RemoteAccessChoice {
  param([AllowNull()]$Value, [Parameter(Mandatory)][string[]]$Allowed)
  return $Value -is [string] -and $Value -in $Allowed
}

function Test-RemoteAccessSetting {
  param([Parameter(Mandatory)][string]$Kind, [AllowNull()]$Value)
  $maximum = @{ Port = 65535; Minutes = 43200 }
  if ($maximum.ContainsKey($Kind)) { return Test-RemoteAccessNumber -Value $Value -Maximum $maximum[$Kind] }
  switch ($Kind) {
    'Flag' { return $Value -is [bool] }
    'Profiles' { return Test-RemoteAccessList -Value $Value -Allowed 'Any', 'Domain', 'Private', 'Public' }
    'Addresses' { return Test-RemoteAccessAddressList -Value $Value }
    'SecurityLayer' { return Test-RemoteAccessChoice -Value $Value -Allowed 'RDP', 'Negotiate', 'TLS' }
    'Encryption' { return Test-RemoteAccessChoice -Value $Value -Allowed 'ClientCompatible', 'High', 'FIPS' }
    default { return Test-RemoteAccessList -Value $Value }
  }
}

function Assert-RemoteAccessSection {
  param([Parameter(Mandatory)][string]$Name, [AllowNull()]$Section, [Parameter(Mandatory)][hashtable]$Rules)
  if ($Section -isnot [System.Management.Automation.PSCustomObject]) { throw "Remote access catalog: $Name must be an object." }
  foreach ($property in $Section.PSObject.Properties) {
    if ($property.Name -like '_*') { continue }
    if (-not $Rules.ContainsKey($property.Name)) { throw "Remote access catalog: $Name has the unknown setting '$($property.Name)'." }
    if (-not (Test-RemoteAccessSetting -Kind $Rules[$property.Name] -Value $property.Value)) { throw "Remote access catalog: $Name.$($property.Name) has an invalid value: $(@($property.Value) -join ', ')." }
  }
}

function Assert-RemoteAccessCatalog {
  param([Parameter(Mandatory)]$Catalog)
  $rules = Get-RemoteAccessSettingRule
  $sections = @($Catalog.PSObject.Properties | Where-Object { $_.Name -notlike '_*' })
  $unknown = @($sections | Where-Object { -not $rules.ContainsKey($_.Name) } | ForEach-Object { $_.Name })
  if ($unknown.Count -gt 0) { throw "Remote access catalog: unknown sections: $($unknown -join ', ')." }
  if ($sections.Count -eq 0) { throw 'Remote access catalog: it holds neither RDP nor RemoteAssistance.' }
  foreach ($section in $sections) { Assert-RemoteAccessSection -Name $section.Name -Section $section.Value -Rules $rules[$section.Name] }
  $rdp = Get-OptionalProperty -Object $Catalog -Name 'RDP'
  if ($null -ne $rdp) { Assert-RemoteDesktopSection -Section $rdp }
}

function Assert-RemoteDesktopSection {
  # Rules between settings; each value was already checked on its own.
  param([Parameter(Mandatory)]$Section)
  if ($null -eq (Get-OptionalProperty -Object $Section -Name 'Enable')) { throw 'Remote access catalog: RDP.Enable is missing. Say explicitly whether RDP is on or off.' }
  if ((Get-OptionalProperty -Object $Section -Name 'EnforceGroupMembership') -and @(Get-OptionalProperty -Object $Section -Name 'AllowedGroups' -Default @()).Count -eq 0) {
    throw 'Remote access catalog: RDP.EnforceGroupMembership needs at least one entry in AllowedGroups.'
  }
}

function Get-RemoteAccessCatalog {
  param([AllowEmptyString()][string]$CatalogPath, [AllowEmptyString()][string]$ConfigPath)

  $defaults = Get-DefaultCatalog
  $catalog = Read-RequiredJsonFile -Path $CatalogPath -Label 'Remote access catalog'
  if ($null -eq $catalog) { $catalog = Read-ConfiguredCatalog -ConfigPath $ConfigPath -Section 'RDP' }
  if ($null -eq $catalog) { return $defaults }
  Assert-RemoteAccessCatalog -Catalog $catalog
  $effective = [ordered]@{ RDP = $null; RemoteAssistance = $null }
  foreach ($name in 'RDP', 'RemoteAssistance') {
    $section = Get-OptionalProperty -Object $catalog -Name $name
    if ($null -eq $section) { continue }
    $values = [ordered]@{}
    foreach ($default in $defaults.$name.PSObject.Properties) { $values[$default.Name] = Get-OptionalProperty -Object $section -Name $default.Name -Default $default.Value }
    $effective[$name] = [pscustomobject]$values
  }
  return [pscustomobject]$effective
}
