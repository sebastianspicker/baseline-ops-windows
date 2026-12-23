#requires -version 5.1
<#
.SYNOPSIS
  Provides private Office and browser hardening phases.
.DESCRIPTION
  Preserves capability-local policy, confirmation, error, and proof semantics for the public entry point.
#>

function Get-DefaultOfficeBrowserCatalog {
  return @"
{
  "Office": {
    "VersionMajor": 16,
    "MacrosMode": "SignedOnly",
    "BlockMacrosFromInternet": true,
    "DisableTrustedLocations": true,
    "ProtectedView": { "Internet": true, "UnsafeLocations": true, "Outlook": true },
    "AccessVBOM": false
  },
  "Edge": {
    "PolicyHive": "Mandatory",
    "SmartScreen": true,
    "PUA": true,
    "TrackingPrevention": "Balanced",
    "PasswordManager": false,
    "AutofillAddress": false,
    "AutofillCreditCard": false,
    "SSLVersionMin": "tls1.2",
    "SyncDisabled": true,
    "HomePageURL": null,
    "RestoreOnStartup": 4,
    "StartupURLs": []
  },
  "Firefox": {
    "Enable": true,
    "DistributionDir": null,
    "DisableAppUpdate": true,
    "DisableTelemetry": true,
    "PasswordManagerEnabled": false,
    "TrackingProtection": "strict",
    "TLSMin": 3,
    "BlockAllAddonsExcept": [],
    "InstallAddons": []
  },
  "Proof": {
    "OutFile": null
  }
}
"@
}

function Load-Catalog {
  [CmdletBinding()]
  param(
    [string]$CatalogPath,
    [string]$ConfigPath,
    [string]$DefaultCatalogJson
  )

  $default = $DefaultCatalogJson | ConvertFrom-Json -ErrorAction Stop
  $notes = New-Object System.Collections.Generic.List[string]
  $loadedFrom = 'CatalogPath'
  $catalog = Read-RequiredJsonFile -Path $CatalogPath -Label 'Office/browser catalog'
  if ($null -eq $catalog) {
    $loadedFrom = 'ConfigPath->OfficeBrowser.CatalogPath'
    $catalog = Read-ConfiguredCatalog -ConfigPath $ConfigPath -Section 'OfficeBrowser'
  }
  if ($null -eq $catalog) {
    $loadedFrom = 'EmbeddedDefaults'
    $catalog = $DefaultCatalogJson | ConvertFrom-Json -ErrorAction Stop
  }

  Complete-OfficeBrowserCatalogSections -Catalog $catalog -Default $default -Notes $notes
  Assert-OfficeBrowserCatalog -Catalog $catalog

  [pscustomobject]@{
    Catalog = $catalog
    Defaults = $default
    LoadedFrom = $loadedFrom
    Notes = @($notes)
  }
}

# -----------------------------
# Hardeners
# -----------------------------

# Evaluates and optionally remediates the supported Office policy set while
# emitting one proof item per decision for later aggregation.

function Add-OfficeBrowserMissingKey {
  # A missing key is read as null, which the hardeners take as "their default" or "not managed".
  param($Section, $Default)
  foreach ($key in $Default.PSObject.Properties) {
    if (-not $Section.PSObject.Properties[$key.Name]) { $Section | Add-Member -NotePropertyName $key.Name -NotePropertyValue $null }
  }
}

function Complete-OfficeBrowserCatalogSections {
  param($Catalog, $Default, $Notes)
  foreach ($name in @('Office', 'Edge', 'Firefox', 'Proof')) {
    $property = $Catalog.PSObject.Properties[$name]
    if (-not $property -or $null -eq $property.Value) {
      $Catalog | Add-Member -NotePropertyName $name -NotePropertyValue $Default.$name -Force
      $Notes.Add("$name section missing; defaults applied.") | Out-Null
      continue
    }
    if ($property.Value -isnot [System.Management.Automation.PSCustomObject]) { throw "Office/browser catalog section is not an object: $name" }
    Add-OfficeBrowserMissingKey -Section $property.Value -Default $Default.$name
  }
  $view = $Catalog.Office.ProtectedView
  if ($null -eq $view) { return }
  if ($view -isnot [System.Management.Automation.PSCustomObject]) { throw 'Office/browser catalog value is not an object: Office.ProtectedView' }
  Add-OfficeBrowserMissingKey -Section $view -Default $Default.Office.ProtectedView
}

function Test-OfficeBrowserInteger {
  param($Value, [int]$Minimum, [int]$Maximum)
  return ($Value -is [int] -or $Value -is [long]) -and $Value -ge $Minimum -and $Value -le $Maximum
}

function Get-OfficeBrowserCatalogRules {
  $flag = { param($v) $v -is [bool] }
  $text = { param($v) $v -is [string] }
  $list = { param($v) @(@($v) | Where-Object { $_ -isnot [string] }).Count -eq 0 }
  return @{
    Office = @{ VersionMajor = { param($v) Test-OfficeBrowserInteger -Value $v -Minimum 11 -Maximum 30 }
      MacrosMode = { param($v) $v -in @('SignedOnly', 'DisableAll') }
      BlockMacrosFromInternet = $flag; DisableTrustedLocations = $flag; AccessVBOM = $flag
    }
    ProtectedView = @{ Internet = $flag; UnsafeLocations = $flag; Outlook = $flag }
    Edge = @{ PolicyHive = { param($v) $v -in @('Mandatory', 'Recommended') }
      SmartScreen = $flag; PUA = $flag; PasswordManager = $flag; AutofillAddress = $flag; AutofillCreditCard = $flag; SyncDisabled = $flag
      TrackingPrevention = { param($v) $v -in @('Basic', 'Balanced', 'Strict') }
      SSLVersionMin = { param($v) $v -in @('tls1', 'tls1.1', 'tls1.2', 'tls1.3') }
      HomePageURL = $text; StartupURLs = $list
      RestoreOnStartup = { param($v) (Test-OfficeBrowserInteger -Value $v -Minimum 1 -Maximum 6) -and $v -notin 2, 3 }
    }
    Firefox = @{ Enable = $flag; DisableAppUpdate = $flag; DisableTelemetry = $flag; PasswordManagerEnabled = $flag
      TrackingProtection = { param($v) $v -in @('strict', 'standard') }
      TLSMin = { param($v) Test-OfficeBrowserInteger -Value $v -Minimum 1 -Maximum 4 }
      BlockAllAddonsExcept = $list; InstallAddons = $list
    }
  }
}

function Assert-OfficeBrowserCatalog {
  # Checked before the first change: an unknown value is never replaced by a default.
  param($Catalog)
  $rules = Get-OfficeBrowserCatalogRules
  $sections = @{ Office = $Catalog.Office; ProtectedView = $Catalog.Office.ProtectedView; Edge = $Catalog.Edge; Firefox = $Catalog.Firefox }
  foreach ($name in $rules.Keys) {
    if ($null -ne $sections[$name]) { Assert-OfficeBrowserSection -Name $name -Section $sections[$name] -Rules $rules[$name] }
  }
  if ($Catalog.Firefox.DistributionDir) { [void](Get-FirefoxDistDir -FirefoxCfg $Catalog.Firefox) }
}

function Assert-OfficeBrowserSection {
  param([Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)]$Section, [Parameter(Mandatory)][hashtable]$Rules)
  foreach ($key in $Rules.Keys) {
    $value = Get-OptionalProperty -Object $Section -Name $key
    if ($null -ne $value -and -not (& $Rules[$key] $value)) { throw "Office/browser catalog value is not allowed: $Name.$key = '$value'" }
  }
}
