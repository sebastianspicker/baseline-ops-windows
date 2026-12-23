<#
.SYNOPSIS
Serialization and v2 result object utilities.

.DESCRIPTION
Provides functions to save objects as JSON or CSV, create standardized v2 result
objects, and write result objects in the configured output format.
#>

Set-StrictMode -Version Latest
Microsoft.PowerShell.Core\Import-Module ([System.IO.Path]::Combine($PSScriptRoot, 'Validation.psm1'))

<#
.SYNOPSIS
  Converts scalar or collection input to an object array.
.DESCRIPTION
  Normalizes serialization inputs while preserving null and enumerable values.
#>
function ConvertTo-ObjectArray {
  [CmdletBinding()]
  param([AllowNull()][object]$InputObject)

  if ($null -eq $InputObject) { return ,@() }

  if ($InputObject -is [System.Collections.IEnumerable] -and $InputObject -isnot [string]) {
    $items = New-Object System.Collections.Generic.List[object]
    foreach ($item in $InputObject) {
      $items.Add($item) | Out-Null
    }
    return ,$items.ToArray()
  }

  return ,@($InputObject)
}

<#
.SYNOPSIS
  Serializes an object to a JSON file.
.PARAMETER InputObject
  Object to serialize.
.PARAMETER Path
  Output file path. Parent directory is created if needed.
.PARAMETER Depth
  JSON serialization depth (default 20).
.PARAMETER NoBom
  Retained for compatibility. JSON is always UTF-8 without a byte-order mark.
#>
function Save-Json {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)]
    [object]$InputObject,
    [Parameter(Mandatory)]
    [string]$Path,
    [int]$Depth = 20,
    [switch]$NoBom
  )

  if ([string]::IsNullOrWhiteSpace($Path)) {
    throw 'Save-Json: Path cannot be null or empty.'
  }
  if (Validation\Test-PathTraversal -Path $Path) {
    throw 'Save-Json: Path must not contain path traversal segments ("..").'
  }
  # Resolve once (after the traversal check, which resolution would erase) so the check and the write see the same file.
  $Path = Validation\Resolve-FileSystemProviderPath -Path $Path
  if (-not (Validation\Initialize-SafeOutputFilePath -Path $Path)) {
    throw 'Save-Json: Path must reference a local file without traversal, UNC/device, or reparse-point components.'
  }

  $json = $InputObject | ConvertTo-Json -Depth $Depth
  $null = $NoBom
  $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
  [System.IO.File]::WriteAllText($Path, $json, $utf8NoBom)
}

function ConvertTo-CsvSafeCellValue {
  [CmdletBinding()]
  param([AllowNull()][object]$Value)

  if ($Value -is [string] -and $Value -match '^[\s\x00-\x1F]*[=+\-@]') {
    return "'$Value"
  }
  return $Value
}

function Test-CsvNestedValue {
  [CmdletBinding()]
  [OutputType([bool])]
  param([AllowNull()][object]$Value)

  if ($null -eq $Value -or $Value -is [string]) { return $false }
  return $Value -is [System.Collections.IEnumerable] -or $Value.GetType() -eq [System.Management.Automation.PSCustomObject]
}

function Get-CsvColumnUnion {
  [CmdletBinding()]
  [OutputType([string[]])]
  param([Parameter(Mandatory)][AllowEmptyCollection()][object[]]$InputObject)

  $columns = New-Object System.Collections.Generic.List[string]
  $seen = New-Object System.Collections.Generic.HashSet[string]([System.StringComparer]::OrdinalIgnoreCase)
  foreach ($item in @($InputObject | Where-Object { $null -ne $_ })) {
    foreach ($property in $item.PSObject.Properties) { if ($seen.Add($property.Name)) { $columns.Add($property.Name) } }
  }
  return ,$columns.ToArray()
}

function ConvertTo-CsvSafeObject {
  [CmdletBinding()]
  param([AllowNull()][object]$InputObject, [Parameter(Mandatory)][AllowEmptyCollection()][string[]]$Column)

  if ($null -eq $InputObject) {
    return $null
  }

  $safeProperties = [ordered]@{}
  foreach ($name in $Column) {
    $property = $InputObject.PSObject.Properties[$name]
    $value = if ($null -eq $property) { $null } else { $property.Value }
    if (Test-CsvNestedValue -Value $value) { $value = ConvertTo-Json -InputObject $value -Compress -Depth 8 }
    $safeProperties[$name] = ConvertTo-CsvSafeCellValue -Value $value
  }
  return [pscustomobject]$safeProperties
}

<#
.SYNOPSIS
  Exports objects to a CSV file.
.PARAMETER InputObject
  Objects to export. An empty collection writes an empty file.
.PARAMETER Path
  Output CSV file path. Parent directory is created if needed.
#>
function Save-Csv {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)]
    [AllowEmptyCollection()]
    [object[]]$InputObject,
    [Parameter(Mandatory)]
    [string]$Path
  )

  if (Validation\Test-PathTraversal -Path $Path) {
    throw 'Save-Csv: Path must not contain path traversal segments ("..").'
  }
  $Path = Validation\Resolve-FileSystemProviderPath -Path $Path
  if (-not (Validation\Initialize-SafeOutputFilePath -Path $Path)) {
    throw 'Save-Csv: Path must reference a local file without traversal, UNC/device, or reparse-point components.'
  }

  # ConvertTo-Csv takes its columns from the first row, so fix the ordered union of all rows' columns first.
  $columns = Get-CsvColumnUnion -InputObject $InputObject
  $safeInput = foreach ($item in $InputObject) {
    ConvertTo-CsvSafeObject -InputObject $item -Column $columns
  }
  $lines = @($safeInput | ConvertTo-Csv -NoTypeInformation)
  $csv = if ($lines.Count -gt 0) { ($lines -join "`r`n") + "`r`n" } else { '' }
  $utf8Bom = New-Object System.Text.UTF8Encoding($true)
  [System.IO.File]::WriteAllText($Path, $csv, $utf8Bom)
}

<#
.SYNOPSIS
  Creates a standardized v2 result object.
.PARAMETER ScriptName
  Name of the calling script (e.g. '27-Defender-Health-Audit.ps1').
.PARAMETER Mode
  Execution mode: Audit or Remediate.
.PARAMETER Result
  Overall result: OK, WARN, or FAIL.
.PARAMETER Findings
  Array of finding objects to include.
.PARAMETER Summary
  Optional summary object with script-specific details.
.PARAMETER Metadata
  Optional hashtable of additional metadata.
.PARAMETER SchemaVersion
  Schema version string (default '2.0').
#>
function Get-V2ResultObject {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)]
    [string]$ScriptName,
    [Parameter(Mandatory)]
    [ValidateSet('Audit','Remediate')]
    [string]$Mode,
    [Parameter(Mandatory)]
    [ValidateSet('OK','WARN','FAIL')]
    [string]$Result,
    [AllowNull()]
    [object]$Findings = @(),
    [object]$Summary = $null,
    [hashtable]$Metadata = @{},
    [string]$SchemaVersion = '2.0'
  )

  $findingArray = @()
  if ($null -ne $Findings) {
    if ($Findings -is [System.Collections.IEnumerable] -and $Findings -isnot [string]) {
      $tmp = New-Object System.Collections.Generic.List[object]
      foreach ($finding in $Findings) {
        $tmp.Add($finding) | Out-Null
      }
      $findingArray = $tmp.ToArray()
    } else {
      $findingArray = @($Findings)
    }
  }

  return [pscustomobject]@{
    SchemaVersion = $SchemaVersion
    ScriptName    = $ScriptName
    Mode          = $Mode
    ComputerName  = $env:COMPUTERNAME
    TimestampUtc  = (Get-Date).ToUniversalTime().ToString('o')
    Result        = $Result
    Findings      = $findingArray
    Summary       = $Summary
    Metadata      = $Metadata
  }
}

<#
.SYNOPSIS
  Maps a v2 result token to its process exit code.
.PARAMETER Result
  Overall result token: OK, WARN, or FAIL.
#>
function Get-V2ExitCode {
  [CmdletBinding()]
  [OutputType([int])]
  param(
    [Parameter(Mandatory)]
    [ValidateSet('OK','WARN','FAIL')]
    [string]$Result
  )

  switch ($Result) {
    'OK'   { return 0 }
    'WARN' { return 2 }
    'FAIL' { return 1 }
  }
}

<#
.SYNOPSIS
  Returns a validation error for an invalid v2 output configuration.
.PARAMETER OutputFormat
  Output format: Console, Json, Csv, or None.
.PARAMETER OutputPath
  File path required for Json and Csv formats.
#>
function Get-V2OutputConfigurationError {
  [CmdletBinding()]
  [OutputType([string])]
  param(
    [ValidateSet('Console','Json','Csv','None')]
    [string]$OutputFormat = 'Console',
    [AllowNull()]
    [string]$OutputPath
  )

  if ($OutputFormat -notin @('Json', 'Csv')) {
    return $null
  }
  if ([string]::IsNullOrWhiteSpace($OutputPath)) {
    return "OutputPath is required when OutputFormat is $OutputFormat."
  }
  if (Validation\Test-PathTraversal -Path $OutputPath) {
    return 'OutputPath must not contain path traversal segments ("..").'
  }
  if (Test-Path -LiteralPath $OutputPath -PathType Container) {
    return 'OutputPath must reference a file, not a directory.'
  }
  if (-not (Validation\Test-SafeOutputFilePath -Path $OutputPath)) {
    return 'OutputPath must reference a local file without traversal, UNC/device, or reparse-point components.'
  }

  return $null
}

<#
.SYNOPSIS
  Writes a result object in the specified output format.
.PARAMETER ResultObject
  The v2 result object to output.
.PARAMETER OutputFormat
  Output format: Console, Json, Csv, or None.
.PARAMETER OutputPath
  File path required for Json and Csv formats.
#>
function Write-ResultObject {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)]
    [object]$ResultObject,
    [ValidateSet('Console','Json','Csv','None')]
    [string]$OutputFormat = 'Console',
    [string]$OutputPath
  )

  $configurationError = Get-V2OutputConfigurationError -OutputFormat $OutputFormat -OutputPath $OutputPath
  if ($configurationError) {
    throw $configurationError
  }

  switch ($OutputFormat) {
    'None' {
      return
    }
    'Console' {
      return
    }
    'Json' {
      Save-Json -InputObject $ResultObject -Path $OutputPath -Depth 10 -NoBom
      return
    }
    'Csv' {
      if ($null -ne $ResultObject.PSObject.Properties['Findings']) {
        Save-Csv -InputObject @($ResultObject.Findings) -Path $OutputPath
      } else {
        Save-Csv -InputObject @($ResultObject) -Path $OutputPath
      }
      return
    }
  }
}

<#
.SYNOPSIS
  Exports several named tables to CSV files next to each other.
.DESCRIPTION
  C:\Out\report.csv with the tables summary and findings gives
  report_summary.csv and report_findings.csv in C:\Out.
.PARAMETER Path
  Path of the report. Its folder and its name without extension are used.
.PARAMETER Table
  Table name to rows.
#>
function Save-CsvSet {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)][string]$Path,
    [Parameter(Mandatory)][System.Collections.IDictionary]$Table
  )

  $folder = Split-Path -Path $Path -Parent
  if (-not $folder) { $folder = (Get-Location).Path }
  $base = [System.IO.Path]::GetFileNameWithoutExtension($Path)
  foreach ($name in $Table.Keys) {
    Save-Csv -InputObject @($Table[$name]) -Path (Join-Path $folder ('{0}_{1}.csv' -f $base, $name))
  }
}

Export-ModuleMember -Function `
  ConvertTo-ObjectArray, `
  Save-Json, `
  Save-Csv, `
  Save-CsvSet, `
  Get-V2ResultObject, `
  Get-V2ExitCode, `
  Get-V2OutputConfigurationError, `
  Write-ResultObject
