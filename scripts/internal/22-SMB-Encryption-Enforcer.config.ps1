<#
.SYNOPSIS
Reads the settings of the SMB encryption enforcer.

.DESCRIPTION
A configuration file that was given but cannot be used, names an unknown setting or holds an unknown value
throws, so that a typing error never widens a change from named shares to the whole server.
#>

function ConvertTo-SmbBoolOrNull {
  param($Value)
  if ($null -eq $Value) { return $null }
  if ($Value -is [bool]) { return $Value }
  $text = ([string]$Value).Trim()
  if ($text -match '^(?i:true|1|yes|y|on|enable|enabled)$') { return $true }
  if ($text -match '^(?i:false|0|no|n|off|disable|disabled)$') { return $false }
  return $null
}

function Resolve-SmbSettingsPath {
  param([string]$JsonPath, [string]$ConfigPath)

  if ($JsonPath -and $ConfigPath -and $JsonPath -ne $ConfigPath) { throw '-JsonPath and -ConfigPath name different files; pass only one of them.' }
  if ($JsonPath) { return $JsonPath }
  return $ConfigPath
}

function Get-SmbSettings {
  param([AllowNull()][AllowEmptyString()][string]$JsonPath, [AllowNull()][AllowEmptyString()][string]$ConfigPath)

  $settings = @{ RemediationScope = 'ServerGlobal'; ShareName = @(); ApplyClientRequireEncryption = $false; EnableRejectUnencryptedAccess = $false }
  $config = Read-RequiredJsonFile -Path (Resolve-SmbSettingsPath -JsonPath $JsonPath -ConfigPath $ConfigPath)
  if ($null -eq $config) { return [pscustomobject]$settings }
  # Mode comes first, so that an explicit RemediationScope wins over a scope given as Mode.
  if ($config.PSObject.Properties['Mode']) { Set-SmbScopeFromMode -Settings $settings -Value $config.Mode }
  foreach ($property in $config.PSObject.Properties) { Set-SmbSetting -Settings $settings -Name $property.Name -Value $property.Value }
  return [pscustomobject]$settings
}

# Configuration never activates remediation; only -Mode Remediate on the command line does.
function Set-SmbScopeFromMode {
  param([hashtable]$Settings, $Value)

  $mode = [string]$Value
  if (@('Audit','AuditOnly') -contains $mode) { return }
  if (@('Remediate','ServerGlobal','ShareOnly') -notcontains $mode) { throw "Configuration file cannot be used: unknown Mode '$mode'." }
  Write-Warning -Message ('Config Mode ''{0}'' was ignored. Use -Mode Remediate on the command line to remediate.' -f $mode)
  if ($mode -ne 'Remediate') { $Settings.RemediationScope = $mode }
}

function Set-SmbSetting {
  param([hashtable]$Settings, [string]$Name, $Value)

  switch ($Name) {
    'Mode' { }
    'RemediationScope' { $Settings.RemediationScope = ConvertTo-SmbSettingScope -Value $Value }
    'ShareName' { $Settings.ShareName = @(Get-SmbConfiguredShareName -Value $Value) }
    { $_ -in 'ApplyClientRequireEncryption','EnableRejectUnencryptedAccess' } { $Settings[$Name] = ConvertTo-SmbSettingFlag -Name $Name -Value $Value }
    # Force skips the confirmation prompts; only the command line may grant that.
    'Force' { Write-Warning -Message 'Config Force was ignored. Use -Force on the command line to skip confirmation prompts.' }
    default {
      if ($Name -notlike '_*') { throw "Configuration file cannot be used: unknown setting '$Name'." }
    }
  }
}

function ConvertTo-SmbSettingScope {
  param($Value)
  if (@('ServerGlobal','ShareOnly') -notcontains [string]$Value) { throw "Configuration file cannot be used: unknown RemediationScope '$Value'." }
  return [string]$Value
}

function ConvertTo-SmbSettingFlag {
  param([string]$Name, $Value)
  $flag = ConvertTo-SmbBoolOrNull $Value
  if ($null -eq $flag) { throw "Configuration file cannot be used: $Name must be true or false." }
  return $flag
}

function Get-SmbConfiguredShareName {
  param($Value)
  foreach ($name in @($Value)) {
    if ($name -isnot [string] -or [string]::IsNullOrWhiteSpace($name)) { throw 'Configuration file cannot be used: ShareName must hold share names.' }
    $name
  }
}
