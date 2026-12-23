#requires -version 5.1
<#
.SYNOPSIS
  Provides private Office and browser hardening phases.
.DESCRIPTION
  Preserves capability-local policy, confirmation, error, and proof semantics for the public entry point.
#>

function Get-FirefoxDistDir {
  # The catalog may name the folder, but only one of the two Program Files locations is written.
  [CmdletBinding()]
  param([Parameter(Mandatory)][object]$FirefoxCfg)

  $paths = @(@(
      [Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles),
      [Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFilesX86)
    ) | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | ForEach-Object { Join-Path $_ 'Mozilla Firefox\distribution' })
  if ($paths.Count -eq 0) { throw 'A trusted Program Files directory could not be resolved.' }
  $explicit = Get-TextOrNull $FirefoxCfg.DistributionDir
  if ($explicit) {
    $wanted = $explicit.Replace('/', '\').TrimEnd('\')
    $match = @($paths | Where-Object { $_.Replace('/', '\') -eq $wanted }) | Select-Object -First 1
    if (-not $match) { throw "Firefox.DistributionDir must be one of: $($paths -join ', '). Not: $explicit" }
    return $match
  }
  foreach ($p in $paths) {
    if (Test-Path -LiteralPath (Split-Path -Parent $p)) {
      return $p
    }
  }
  return $paths[0]
}

# Builds the complete policies.json object in memory first so remediation writes
# a coherent Firefox policy document rather than incrementally mutating JSON.

function Build-FirefoxPolicies {
  # Names and value types follow Mozilla's policy templates; Firefox ignores anything else.
  [CmdletBinding()]
  param([Parameter(Mandatory)][object]$FirefoxCfg)

  $tlsMin = Get-IntDefault $FirefoxCfg.TLSMin 3
  $tracking = [ordered]@{ Value = $true }
  if ((Get-TextOrNull $FirefoxCfg.TrackingProtection) -ne 'standard') {
    $tracking.Cryptomining = $true
    $tracking.Fingerprinting = $true
  }

  $pol = [ordered]@{
    policies = [ordered]@{
      DisableAppUpdate = [bool](Get-BoolDefault $FirefoxCfg.DisableAppUpdate $true)
      DisableTelemetry = [bool](Get-BoolDefault $FirefoxCfg.DisableTelemetry $true)
      DisableFirefoxStudies = $true
      BlockAboutConfig = $true
      DNSOverHTTPS = [ordered]@{ Enabled = $false }
      SearchSuggestEnabled = $false
      EnableTrackingProtection = $tracking
      PasswordManagerEnabled = [bool](Get-BoolDefault $FirefoxCfg.PasswordManagerEnabled $false)
      OfferToSaveLogins = $false
      OfferToSaveLoginsDefault = $false
      SSLVersionMin = @('tls1', 'tls1.1', 'tls1.2', 'tls1.3')[$tlsMin - 1]
    }
  }

  Set-FirefoxAddonPolicy -Policy $pol -FirefoxCfg $FirefoxCfg

  return $pol
}

# Compares the desired Firefox policy document with the installed file and
# writes only through the trusted distribution directory when remediation runs.

function Ensure-Firefox {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)][object]$FirefoxCfg,
    [switch]$Remediate,
    $DecisionContext
  )

  $items = New-Object System.Collections.Generic.List[object]

  $enabled = Get-BoolDefault $FirefoxCfg.Enable $true
  if (-not $enabled) {
    $r = Get-ProofItem -Product 'Firefox' -Area 'EnterprisePolicies' -Policy 'Enable' -Target 'N/A' -Name 'Enable' -Type String -Expected 'true' -Observation @{ Actual = 'false'
      Compliant = $true
      Changed = $false
      Message = 'Skipped (Enable=false)'
    }
    $items.Add($r) | Out-Null
    return $items
  }

  $dist = Get-FirefoxDistDir -FirefoxCfg $FirefoxCfg
  $polPath = Join-Path $dist 'policies.json'
  $items.Add((Resolve-FirefoxPolicyProof -Directory $dist -Path $polPath -Desired (Build-FirefoxPolicies -FirefoxCfg $FirefoxCfg) -Remediate:$Remediate -DecisionContext $DecisionContext)) | Out-Null

  Add-FirefoxDistributionProof -Items $items -Directory $dist

  return $items
}

function New-FirefoxPolicyItem {
  param([string]$Path, [string]$Actual, [bool]$Compliant, [bool]$Changed, [string]$Message)
  return (Get-ProofItem -Product 'Firefox' -Area 'EnterprisePolicies' -Policy 'policies.json' -Target $Path -Name 'policies.json' -Type File -Expected 'AsBuilt' -Observation @{ Actual = $Actual
      Compliant = $Compliant
      Changed = $Changed
      Message = $Message
    })
}

function Resolve-FirefoxPolicyProof {
  param([string]$Directory, [string]$Path, $Desired, [switch]$Remediate, $DecisionContext)
  # A file that cannot be read may hold certificates or proxy settings, so it is left as it is.
  try { $existing = Read-FirefoxPolicyFile -Path $Path }
  catch { return (New-FirefoxPolicyItem -Path $Path -Actual 'Unreadable' -Message "The existing file cannot be read, so it was not changed: $($_.Exception.Message)") }
  if (Test-FirefoxPolicyEquivalent -Existing $existing -Desired $Desired) { return (New-FirefoxPolicyItem -Path $Path -Actual 'Same' -Compliant $true) }
  if (-not $Remediate) { return (New-FirefoxPolicyItem -Path $Path -Actual 'Different' -Message 'Drift detected') }
  if (-not $DecisionContext.ShouldProcess($Path, 'Write Firefox policies and keep a copy of the old file')) {
    return (New-FirefoxPolicyItem -Path $Path -Actual 'Different' -Message 'Set skipped by confirmation/WhatIf')
  }
  return (Write-FirefoxPolicyProof -Directory $Directory -Path $Path -Existing $existing -Desired $Desired)
}

# -----------------------------
# Formatted console summary
# -----------------------------

function Set-FirefoxAddonPolicy {
  param($Policy, $FirefoxCfg)
  $allow = @()
  if ($FirefoxCfg.BlockAllAddonsExcept) {
    $allow = @($FirefoxCfg.BlockAllAddonsExcept)
  }

  $install = @()
  if ($FirefoxCfg.InstallAddons) {
    $install = @($FirefoxCfg.InstallAddons)
  }

  if ($install.Count -gt 0) {
    $Policy.policies.Extensions = [ordered]@{ Install = @($install) }
  }
  if ($allow.Count -gt 0) {
    $settings = [ordered]@{ '*' = [ordered]@{ installation_mode = 'blocked' } }
    foreach ($id in $allow) {
      $id2 = Get-TextOrNull $id
      if ($id2) {
        $settings[$id2] = [ordered]@{ installation_mode = 'allowed' }
      }
    }
    $Policy.policies.ExtensionSettings = $settings
  }

}

function Read-FirefoxPolicyFile {
  param([string]$Path)
  if (-not (Test-Path -LiteralPath $Path)) { return $null }
  $existing = Get-BoundedUtf8FileContent -Path $Path -MaximumBytes 1048576 | ConvertFrom-Json -ErrorAction Stop
  if ($existing -isnot [System.Management.Automation.PSCustomObject]) { throw 'policies.json is not a JSON object.' }
  $policies = $existing.PSObject.Properties['policies']
  if ($policies -and $policies.Value -isnot [System.Management.Automation.PSCustomObject]) { throw 'policies is not a JSON object.' }
  return $existing
}

function ConvertTo-FirefoxCanonicalValue {
  # The order of keys has no meaning, so both sides are written with sorted keys.
  param($Value)
  if ($Value -is [array]) { return '[' + (@($Value | ForEach-Object { ConvertTo-FirefoxCanonicalValue $_ }) -join ',') + ']' }
  if ($Value -is [System.Management.Automation.PSCustomObject]) {
    $pairs = @{}
    foreach ($property in $Value.PSObject.Properties) { $pairs[$property.Name] = $property.Value }
    $Value = $pairs
  }
  if ($Value -is [System.Collections.IDictionary]) {
    return '{' + (@($Value.Keys | Sort-Object | ForEach-Object { '"' + $_ + '":' + (ConvertTo-FirefoxCanonicalValue $Value[$_]) }) -join ',') + '}'
  }
  return (ConvertTo-Json -InputObject $Value -Compress)
}

function Test-FirefoxPolicyEquivalent {
  # Every desired policy must be there as built. Other policies in the file are not ours.
  param($Existing, $Desired)
  if ($null -eq $Existing -or -not $Existing.PSObject.Properties['policies']) { return $false }
  foreach ($name in $Desired.policies.Keys) {
    $property = $Existing.policies.PSObject.Properties[$name]
    if (-not $property -or (ConvertTo-FirefoxCanonicalValue $property.Value) -cne (ConvertTo-FirefoxCanonicalValue $Desired.policies[$name])) { return $false }
  }
  return $true
}

function Merge-FirefoxPolicies {
  param($Existing, $Desired)
  if ($null -eq $Existing) { return $Desired }
  if (-not $Existing.PSObject.Properties['policies']) { $Existing | Add-Member -NotePropertyName policies -NotePropertyValue ([pscustomobject]@{}) }
  foreach ($name in $Desired.policies.Keys) { $Existing.policies | Add-Member -NotePropertyName $name -NotePropertyValue $Desired.policies[$name] -Force }
  return $Existing
}

function Write-FirefoxPolicyProof {
  param([string]$Directory, [string]$Path, $Existing, $Desired)
  $changed = $false
  try {
    [void](Ensure-Directory -Path $Directory)
    $msg = 'Wrote policies.json'
    if (Test-Path -LiteralPath $Path) {
      $backup = '{0}.{1}.bak' -f $Path, (Get-Date).ToString('yyyyMMddHHmmssfff')
      [System.IO.File]::Copy($Path, $backup, $false)
      $msg = "Wrote policies.json; old file kept as $backup"
    }
    $json = Merge-FirefoxPolicies -Existing $Existing -Desired $Desired | ConvertTo-Json -Depth 20
    [System.IO.File]::WriteAllText($Path, $json, (New-Object System.Text.UTF8Encoding($false)))
    if (-not (Test-FirefoxPolicyEquivalent -Existing (Read-FirefoxPolicyFile -Path $Path) -Desired $Desired)) { throw 'the file reads back differently' }
    $changed = $true
  }
  catch {
    $msg = "Write failed: $($_.Exception.Message)"
  }

  $actual = $(if ($changed) { 'Written' } else { $null })
  return (New-FirefoxPolicyItem -Path $Path -Actual $actual -Compliant $changed -Changed $changed -Message $msg)
}

function Add-FirefoxDistributionProof {
  param($Items, [string]$Directory)
  $r = Get-ProofItem -Product 'Firefox' -Area 'EnterprisePolicies' -Policy 'DistributionDir' -Target $Directory -Name 'DistributionDir' -Type String -Expected 'Auto/Configured' -Observation @{ Actual = $Directory
    Compliant = $true
    Changed = $false
    Message = $null
  }
  $items.Add($r) | Out-Null

}
