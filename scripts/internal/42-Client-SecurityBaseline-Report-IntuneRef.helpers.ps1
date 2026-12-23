<#
.SYNOPSIS
Private value and result helpers for the client security baseline report.

.DESCRIPTION
Normalizes registry and display values and appends report rows for capability 42.
#>

function Test-RegKey {
  [CmdletBinding()]
  param([Parameter(Mandatory)][string]$Path)
  try { Test-Path -Path $Path } catch { $false }
}

function ConvertTo-ScalarString {
  [CmdletBinding()]
  param([object]$Value)

  if ($null -eq $Value) { return $null }
  if ($Value -is [System.Array]) { return ($Value | ForEach-Object { $_.ToString() }) -join ',' }
  return $Value.ToString()
}

function ConvertTo-DisplayString {
  [CmdletBinding()]
  param([object]$Value)

  $s = ConvertTo-ScalarString -Value $Value
  if ([string]::IsNullOrWhiteSpace($s)) { return '<not set>' }
  return $s
}

function Get-ObjectList {
  # Strong list internally, but do NOT expose as typed parameter to avoid empty-collection binding issues.
  New-Object 'System.Collections.Generic.List[object]'
}

function Add-Row {
  [CmdletBinding()]
  param(
    # Accept as object to avoid PowerShell "empty collection" parameter binding pitfalls with generic lists.
    [Parameter(Mandatory)]
    [object]$List,

    [Parameter(Mandatory)]
    [hashtable]$Data
  )

  if ($null -eq $List) { throw "Add-Row: List is null." }

  $row = [pscustomobject]$Data
  $row.PSObject.TypeNames.Insert(0, 'BaselineReport.Row')

  # Support both List[T] and arraylist-like types
  if ($List -is [System.Collections.IList]) {
    [void]$List.Add($row)
    return
  }

  throw ("Add-Row: Unsupported list type: {0}" -f $List.GetType().FullName)
}

function Resolve-VbsStatusText {
  [CmdletBinding()]
  param([object]$Value)

  switch ($Value) {
    0 { 'VBS not enabled' }
    1 { 'VBS enabled, not running' }
    2 { 'VBS enabled and running' }
    default { if ($null -eq $Value) { 'Unknown' } else { "Unknown ($Value)" } }
  }
}

function Resolve-CredentialGuardRunningText {
  [CmdletBinding()]
  param([object]$SecurityServicesRunning)

  $csv = ConvertTo-ScalarString $SecurityServicesRunning
  if ([string]::IsNullOrWhiteSpace($csv)) { return 'Unknown' }
  # Several services run at once; 1 is Credential Guard.
  if (($csv -split ',') -contains '1') { return 'Running' }
  return 'Not running'
}

function Get-LevelForMatch {
  [CmdletBinding()]
  param([object]$MatchValue)

  if ($null -eq $MatchValue) { return 'Dim' }
  if ($MatchValue -eq $true) { return 'Good' }
  'Bad'
}
