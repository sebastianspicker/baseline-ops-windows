<#
.SYNOPSIS
Windows Registry read/write helpers.

.DESCRIPTION
Provides type-safe functions for reading and writing registry values (DWord,
String) with automatic key creation and consistent error handling.
#>

Set-StrictMode -Version Latest

<#
.SYNOPSIS
  Creates a registry key if it does not exist.
.PARAMETER Path
  Registry key path to create.
#>
function Ensure-RegistryKey {
  [CmdletBinding()]
  param([Parameter(Mandatory)][string]$Path)

  if (-not (Test-Path -LiteralPath $Path)) {
    New-Item -Path $Path -Force | Out-Null
  }
}

<#
.SYNOPSIS
  Reads a registry value, returning $null if the key or value does not exist.
.PARAMETER Path
  Registry key path.
.PARAMETER Name
  Value name to read.
#>
function Get-RegValue {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)][string]$Path,
    [Parameter(Mandatory)][string]$Name
  )

  try {
    return (Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction Stop).$Name
  } catch {
    return $null
  }
}

<#
.SYNOPSIS
  Tells a key that cannot be read from one that does not exist.
.DESCRIPTION
  Get-RegValue returns $null for both. $true when the key can be read or does
  not exist; $false when Windows refuses the read.
.PARAMETER Path
  Registry key path.
#>
function Test-RegKeyReadable {
  [CmdletBinding()]
  [OutputType([bool])]
  param([Parameter(Mandatory)][string]$Path)

  try { $null = Get-Item -LiteralPath $Path -ErrorAction Stop; return $true }
  catch { return ([string]$_.CategoryInfo.Category -eq 'ObjectNotFound') }
}

<#
.SYNOPSIS
  Gets the registry value kind, returning $null if it cannot be determined.
.PARAMETER Path
  Registry key path.
.PARAMETER Name
  Value name to inspect.
#>
function Get-RegValueKind {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)][string]$Path,
    [Parameter(Mandatory)][string]$Name
  )

  try {
    return (Get-Item -LiteralPath $Path -ErrorAction Stop).GetValueKind($Name)
  } catch {
    return $null
  }
}

<#
.SYNOPSIS
  Sets a registry value with an explicit registry value kind.
.DESCRIPTION
  Centralizes key creation and ShouldProcess-protected typed value writes.
#>
function Set-RegTypedValue {
  [CmdletBinding(SupportsShouldProcess = $true)]
  param(
    [Parameter(Mandatory)][string]$Path,
    [Parameter(Mandatory)][string]$Name,
    [Parameter(Mandatory)][object]$Value,
    [Parameter(Mandatory)]
    [ValidateSet('DWord','String','QWord','ExpandString','MultiString','Binary')]
    [string]$PropertyType,
    [Parameter(Mandatory)][string]$DisplayType,
    [string[]]$AllowedPrefixes
  )

  if ([string]::IsNullOrWhiteSpace($Name)) { throw "Registry value name cannot be empty." }
  if ($AllowedPrefixes -and -not ($AllowedPrefixes | Where-Object { $Path.StartsWith($_, 'OrdinalIgnoreCase') })) {
    throw "Registry path not in allowed prefixes"
  }

  try {
    if (-not $PSCmdlet.ShouldProcess("$Path\$Name", "Set $DisplayType registry value")) {
      return $false
    }
    Ensure-RegistryKey -Path $Path
    $null = New-ItemProperty -LiteralPath $Path -Name $Name -PropertyType $PropertyType -Value $Value -Force -ErrorAction Stop
    return $true
  } catch {
    Write-Error "Failed to set $DisplayType '$Name' at '$Path': $($_.Exception.Message)"
    return $false
  }
}

<#
.SYNOPSIS
  Sets a REG_DWORD registry value, creating the key if needed.
.PARAMETER Path
  Registry key path.
.PARAMETER Name
  Value name.
.PARAMETER Value
  Integer value to write.
#>
function Set-RegDword {
  [CmdletBinding(SupportsShouldProcess = $true)]
  param(
    [Parameter(Mandatory)][string]$Path,
    [Parameter(Mandatory)][string]$Name,
    [Parameter(Mandatory)][int]$Value,
    [string[]]$AllowedPrefixes
  )

  return (Set-RegTypedValue -Path $Path -Name $Name -Value $Value -PropertyType DWord -DisplayType 'REG_DWORD' -AllowedPrefixes $AllowedPrefixes)
}

<#
.SYNOPSIS
  Sets a REG_SZ registry value, creating the key if needed.
.PARAMETER Path
  Registry key path.
.PARAMETER Name
  Value name.
.PARAMETER Value
  String value to write.
#>
function Set-RegString {
  [CmdletBinding(SupportsShouldProcess = $true)]
  param(
    [Parameter(Mandatory)][string]$Path,
    [Parameter(Mandatory)][string]$Name,
    [Parameter(Mandatory)][string]$Value,
    [string[]]$AllowedPrefixes
  )

  return (Set-RegTypedValue -Path $Path -Name $Name -Value $Value -PropertyType String -DisplayType 'REG_SZ' -AllowedPrefixes $AllowedPrefixes)
}

<#
.SYNOPSIS
  Removes a registry value if it exists. Returns $true if removed.
.PARAMETER Path
  Registry key path.
.PARAMETER Name
  Value name to remove.
#>
function Get-RegistryPropertyLookup {
  param([Parameter(Mandatory)][string]$Path)

  if (-not (Test-Path -LiteralPath $Path)) {
    return [pscustomobject]@{ Properties = $null; Error = $null }
  }
  try {
    return [pscustomobject]@{ Properties = (Get-ItemProperty -LiteralPath $Path -ErrorAction Stop); Error = $null }
  } catch {
    return [pscustomobject]@{ Properties = $null; Error = $_.Exception }
  }
}

function Remove-RegValueIfExists {
  [CmdletBinding(SupportsShouldProcess = $true)]
  param(
    [Parameter(Mandatory)][string]$Path,
    [Parameter(Mandatory)][string]$Name
  )

  $lookup = Get-RegistryPropertyLookup -Path $Path
  if ($null -ne $lookup.Error) {
    Write-Error "Failed to remove registry value '$Name' at '$Path': $($lookup.Error.Message)"
    return $false
  }
  if ($null -eq $lookup.Properties -or $null -eq $lookup.Properties.PSObject.Properties[$Name]) { return $false }
  if (-not $PSCmdlet.ShouldProcess("$Path\$Name", 'Remove registry value')) { return $false }

  try {
    Remove-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction Stop
    return $true
  } catch {
    Write-Error "Failed to remove registry value '$Name' at '$Path': $($_.Exception.Message)"
  }

  return $false
}

<#
.SYNOPSIS
  Reads a REG_DWORD value, returning a default if not found.
.PARAMETER Path
  Registry key path.
.PARAMETER Name
  Value name.
.PARAMETER DefaultValue
  Value returned when the registry entry does not exist.
#>
function Get-RegDword {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)][string]$Path,
    [Parameter(Mandatory)][string]$Name,
    [int]$DefaultValue = 0
  )

  $value = Get-RegDwordOrNull -Path $Path -Name $Name
  if ($null -eq $value) { return $DefaultValue }
  return $value
}

<#
.SYNOPSIS
  Reads a REG_DWORD value, returning $null if not found.
.PARAMETER Path
  Registry key path.
.PARAMETER Name
  Value name.
#>
function Get-RegDwordOrNull {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)][string]$Path,
    [Parameter(Mandatory)][string]$Name
  )
  $value = Get-RegValue -Path $Path -Name $Name
  if ($null -eq $value) { return $null }
  # Windows ignores wrongly typed policy values, so a REG_SZ "1" is not a DWORD 1.
  $kind = Get-RegValueKind -Path $Path -Name $Name
  if ($null -ne $kind -and "$kind" -ne 'DWord') { return $null }
  try {
    return [int]$value
  } catch {
    return $null
  }
}

Export-ModuleMember -Function `
  Ensure-RegistryKey, `
  Get-RegValue, `
  Set-RegDword, `
  Set-RegString, `
  Remove-RegValueIfExists, `
  Get-RegDword, `
  Get-RegDwordOrNull, `
  Test-RegKeyReadable
