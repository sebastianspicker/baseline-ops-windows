<#
.SYNOPSIS
Private reference loading and comparison for the client security baseline report.

.DESCRIPTION
Reads the operator's reference file, refuses one that cannot be compared, and turns mismatches into findings
for capability 42.
#>

function Get-ReferenceDefaults {
  return @{
    Metadata = @{
      Name    = 'DefaultReference'
      Version = '1.0'
      Note    = 'Using built-in defaults because JSON reference was not loaded.'
    }
    Expected = @{
      'CredentialGuard/VBS' = @{
        EnableVirtualizationBasedSecurity = $null
        RequirePlatformSecurityFeatures   = $null
        LsaCfgFlags                       = $null
      }
      'LSAProtection(PPL)' = @{ RunAsPPL = $null }
      'PowerShellLogging(Policy)' = @{
        EnableScriptBlockLogging           = $null
        EnableScriptBlockInvocationLogging = $null
        EnableModuleLogging                = $null
        EnableTranscripting                = $null
      }
      'FirewallProfile' = @{
        Enabled    = $null
        LogAllowed = $null
        LogBlocked = $null
      }
    }
  }
}

function Test-ReferenceScalar {
  param([object]$Value)
  return $null -eq $Value -or $Value -is [string] -or $Value -is [ValueType]
}

function Assert-ReferenceSection {
  # A misspelled section or field would be skipped silently and look like a match.
  param([string]$Name, [object]$Section, [hashtable]$Known)

  if (-not $Known.ContainsKey($Name) -or $Section -isnot [System.Management.Automation.PSCustomObject]) {
    throw "Reference JSON cannot be used: unknown or invalid section '$Name'."
  }
  foreach ($field in $Section.PSObject.Properties) {
    if (-not $Known[$Name].ContainsKey($field.Name) -or -not (Test-ReferenceScalar -Value $field.Value)) {
      throw "Reference JSON cannot be used: unknown field or unusable value '$Name.$($field.Name)'."
    }
  }
}

function Assert-ReferenceShape {
  param([object]$Reference)

  $expected = Get-OptionalProperty -Object $Reference -Name 'Expected'
  if ($expected -isnot [System.Management.Automation.PSCustomObject]) {
    throw 'Reference JSON cannot be used: the Expected object is missing.'
  }
  $known = (Get-ReferenceDefaults).Expected
  foreach ($section in $expected.PSObject.Properties) {
    Assert-ReferenceSection -Name $section.Name -Section $section.Value -Known $known
  }
}

function Read-BaselineReference {
  param([string]$Path)

  $result = [pscustomobject]@{ Loaded = $false; Path = $null; Error = $null; Reference = (Get-ReferenceDefaults) }
  if ([string]::IsNullOrWhiteSpace($Path)) { return $result }
  $result.Path = $Path
  try {
    $reference = Read-RequiredJsonFile -Path $Path -Label 'Reference JSON'
    Assert-ReferenceShape -Reference $reference
    $result.Reference = $reference
    $result.Loaded = $true
  } catch {
    $result.Error = $_.Exception.Message
  }
  return $result
}

function ConvertTo-BaselineValueText {
  # Switches are 1/0 in the registry, True/False in cmdlet output and either of both in a reference file.
  param([object]$Value)

  if ($Value -is [bool] -or $Value -is [enum]) { return [string][int]$Value }
  $text = [string]$Value
  switch ($text) {
    'True' { return '1' }
    'False' { return '0' }
  }
  return $text
}

function Get-BaselineComparedData {
  # Adds Expected_ and Match_ columns for every actual value.
  param([object]$Reference, [string]$Section, [hashtable]$Actual)

  $expectedSection = Get-OptionalProperty -Object (Get-OptionalProperty -Object $Reference -Name 'Expected') -Name $Section
  $data = @{}
  foreach ($field in @($Actual.Keys)) {
    $expected = Get-OptionalProperty -Object $expectedSection -Name $field
    $match = $null
    if ($null -ne $expected) {
      $match = $null -ne $Actual[$field] -and (ConvertTo-BaselineValueText $Actual[$field]) -eq (ConvertTo-BaselineValueText $expected)
    }
    $data[$field] = $Actual[$field]
    $data["Expected_$field"] = $expected
    $data["Match_$field"] = $match
  }
  return $data
}

function Add-BaselineMismatchFindings {
  param([object[]]$Rows)

  foreach ($row in $Rows) {
    foreach ($column in @($row.PSObject.Properties | Where-Object { $_.Name -like 'Match_*' -and $false -eq $_.Value })) {
      $field = $column.Name.Substring(6)
      $where = @($row.Section, (Get-OptionalProperty -Object $row -Name 'Name') | Where-Object { $_ }) -join ' '
      Add-Finding -FindingList $script:Findings -Code 'BASELINE-Mismatch' -Severity 'Medium' `
        -Message ("{0}: {1} is '{2}', expected '{3}'." -f $where, $field, (ConvertTo-DisplayString $row.$field), $row."Expected_$field")
    }
  }
}
