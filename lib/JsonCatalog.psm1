<#
.SYNOPSIS
Safe JSON reading helper.

.DESCRIPTION
Provides safe JSON file reading that returns $null on any error.
For JSON writing, use Save-Json from Serialization.psm1.
#>

Set-StrictMode -Version Latest

Import-Module (Join-Path $PSScriptRoot 'Validation.psm1')
Import-Module (Join-Path $PSScriptRoot 'JsonInput.psm1')

<#
.SYNOPSIS
  Reads and parses a JSON file with explicit load status.
.PARAMETER Path
  Path to the JSON file to read.
#>
function Read-JsonFileWithStatus {
  [CmdletBinding()]
  param(
    [AllowNull()][string]$Path
  )

  $meta = [pscustomobject]@{
    Path     = $Path
    Provided = -not [string]::IsNullOrWhiteSpace($Path)
    Loaded   = $false
    Status   = 'NotProvided'
    Error    = $null
  }

  if ([string]::IsNullOrWhiteSpace($Path)) {
    return [pscustomobject]@{ Data = $null; Meta = $meta }
  }

  if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
    $meta.Status = 'Missing'
    $meta.Error = 'JSON file was not found.'
    return [pscustomobject]@{ Data = $null; Meta = $meta }
  }

  try {
    $jsonInput = JsonInput\Read-BoundedUtf8JsonInput -Path $Path -MaximumBytes 1048576
  } catch {
    $meta.Status = 'Unreadable'
    $meta.Error = $_.Exception.Message
    return [pscustomobject]@{ Data = $null; Meta = $meta }
  }

  if ([string]::IsNullOrWhiteSpace($jsonInput.Text)) {
    $meta.Status = 'Empty'
    $meta.Error = 'JSON file is empty.'
    return [pscustomobject]@{ Data = $null; Meta = $meta }
  }

  if ($null -ne $jsonInput.ParseError) {
    $meta.Status = 'Invalid'
    $meta.Error = $jsonInput.ParseError.Message
    return [pscustomobject]@{ Data = $null; Meta = $meta }
  }

  $data = $jsonInput.Data
  if ($null -eq $data) {
    $meta.Status = 'Invalid'
    $meta.Error = 'JSON did not produce a configuration object.'
    return [pscustomobject]@{ Data = $null; Meta = $meta }
  }
  $meta.Loaded = $true
  $meta.Status = 'Loaded'
  return [pscustomobject]@{ Data = $data; Meta = $meta }
}

<#
.SYNOPSIS
  Reads and parses a JSON file, returning $null on any error.
.PARAMETER Path
  Path to the JSON file to read.
#>
function Read-JsonFileSafe {
  [CmdletBinding()]
  param(
    [string]$Path
  )

  (Read-JsonFileWithStatus -Path $Path).Data
}

<#
.SYNOPSIS
  Reads a JSON file that the operator supplied, or stops the run.
.DESCRIPTION
  Returns $null only when no path was given, so the caller may use its documented defaults.
  A path that was given but cannot be used (rejected, missing, empty, invalid, or not a JSON
  object) throws. Falling back to defaults would audit or change something else than requested.
.PARAMETER Path
  Path as supplied by the operator. Environment variables are expanded.
.PARAMETER Label
  Name of the input for the error message.
#>
function Read-RequiredJsonFile {
  [CmdletBinding()]
  param(
    [AllowNull()][AllowEmptyString()][string]$Path,
    [string]$Label = 'Configuration file'
  )

  if ([string]::IsNullOrWhiteSpace($Path)) { return $null }
  $expanded = [Environment]::ExpandEnvironmentVariables($Path)
  if (Validation\Test-PathTraversal -Path $expanded) { throw "$Label cannot be used (Rejected): path traversal is not allowed." }
  $read = Read-JsonFileWithStatus -Path $expanded
  if (-not $read.Meta.Loaded) { throw "$Label cannot be used ($($read.Meta.Status)): $expanded. $($read.Meta.Error)" }
  if ($read.Data -isnot [System.Management.Automation.PSCustomObject]) { throw "$Label cannot be used (Invalid): $expanded. The top level must be a JSON object." }
  return $read.Data
}

<#
.SYNOPSIS
  Reads the catalog that a configuration file names in <Section>.CatalogPath.
.DESCRIPTION
  A file may name only a catalog on a local drive: whoever controls a network share would otherwise
  decide what is changed. Throws when the section or the path is missing, or the catalog cannot be used.
.PARAMETER ConfigPath
  Configuration file as supplied by the operator. Returns $null when it is empty.
.PARAMETER Section
  Section that holds CatalogPath, for example Firewall.
#>
function Read-ConfiguredCatalog {
  [CmdletBinding()]
  param(
    [AllowNull()][AllowEmptyString()][string]$ConfigPath,
    [Parameter(Mandatory)][string]$Section
  )

  $config = Read-RequiredJsonFile -Path $ConfigPath
  if ($null -eq $config) { return $null }
  $path = [Environment]::ExpandEnvironmentVariables((Get-ConfiguredCatalogPath -Config $config -Section $Section))
  if (-not (Test-LocalCatalogPath -Path $path)) { throw "$Section.CatalogPath must be a full path on a local drive: $path" }
  return Read-RequiredJsonFile -Path $path -Label "$Section catalog"
}

function Get-ConfiguredCatalogPath {
  param([Parameter(Mandatory)]$Config, [Parameter(Mandatory)][string]$Section)

  $entry = $Config.PSObject.Properties[$Section]
  $property = if ($entry -and $entry.Value -is [System.Management.Automation.PSCustomObject]) { $entry.Value.PSObject.Properties['CatalogPath'] }
  if (-not $property -or $property.Value -isnot [string] -or [string]::IsNullOrWhiteSpace($property.Value)) { throw "Configuration file cannot be used: $Section.CatalogPath is missing." }
  return $property.Value
}

function Test-LocalCatalogPath {
  param([Parameter(Mandatory)][string]$Path)

  return Test-LocalDrivePath -Path $Path
}

<#
.SYNOPSIS
  Reads a number from a configuration file.
.DESCRIPTION
  Throws when the value is not a whole number from 1 to Maximum.
.PARAMETER Name
  Setting name for the message.
.PARAMETER Value
  Value from the file.
.PARAMETER Maximum
  Largest accepted number.
#>
function ConvertTo-ConfigNumber {
  [CmdletBinding()]
  [OutputType([int])]
  param([string]$Name, $Value, [int]$Maximum)

  $number = 0
  if (-not [int]::TryParse([string]$Value, [ref]$number) -or $number -lt 1 -or $number -gt $Maximum) {
    throw "Configuration file cannot be used: $Name must be a number from 1 to $Maximum."
  }
  return $number
}

Export-ModuleMember -Function Read-JsonFileSafe,Read-JsonFileWithStatus,Read-RequiredJsonFile,Read-ConfiguredCatalog,Test-LocalCatalogPath,ConvertTo-ConfigNumber
