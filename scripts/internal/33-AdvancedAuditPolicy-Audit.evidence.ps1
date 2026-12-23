<#
.SYNOPSIS
Reads the effective audit policy for script 33.

.DESCRIPTION
auditpol prints subcategory names and settings in the display language. The evidence is therefore keyed by the
subcategory GUID, and the setting is the number in the last column of an auditpol backup file
(0 none, 1 success, 2 failure, 3 both). Columns are read by position.
#>

# Subcategory GUIDs are {0CCE92xx-69AE-11D9-BED3-505054503030}; the English names are the ones used in desired-policy files.
function Get-AuditSubcategoryTable {
  $ids = @{
    'Security State Change' = '10'; 'Security System Extension' = '11'; 'System Integrity' = '12'; 'IPsec Driver' = '13'
    'Other System Events' = '14'; 'Logon' = '15'; 'Logoff' = '16'; 'Account Lockout' = '17'; 'IPsec Main Mode' = '18'
    'IPsec Quick Mode' = '19'; 'IPsec Extended Mode' = '1a'; 'Special Logon' = '1b'; 'Other Logon/Logoff Events' = '1c'
    'Network Policy Server' = '43'; 'User / Device Claims' = '47'; 'Group Membership' = '49'; 'File System' = '1d'
    'Registry' = '1e'; 'Kernel Object' = '1f'; 'SAM' = '20'; 'Certification Services' = '21'; 'Application Generated' = '22'
    'Handle Manipulation' = '23'; 'File Share' = '24'; 'Filtering Platform Packet Drop' = '25'
    'Filtering Platform Connection' = '26'; 'Other Object Access Events' = '27'; 'Detailed File Share' = '44'
    'Removable Storage' = '45'; 'Central Policy Staging' = '46'; 'Sensitive Privilege Use' = '28'
    'Non Sensitive Privilege Use' = '29'; 'Other Privilege Use Events' = '2a'; 'Process Creation' = '2b'
    'Process Termination' = '2c'; 'DPAPI Activity' = '2d'; 'RPC Events' = '2e'; 'Plug and Play Events' = '48'
    'Token Right Adjusted Events' = '4a'; 'Audit Policy Change' = '2f'; 'Authentication Policy Change' = '30'
    'Authorization Policy Change' = '31'; 'MPSSVC Rule-Level Policy Change' = '32'; 'Filtering Platform Policy Change' = '33'
    'Other Policy Change Events' = '34'; 'User Account Management' = '35'; 'Computer Account Management' = '36'
    'Security Group Management' = '37'; 'Distribution Group Management' = '38'; 'Application Group Management' = '39'
    'Other Account Management Events' = '3a'; 'Directory Service Access' = '3b'; 'Directory Service Changes' = '3c'
    'Directory Service Replication' = '3d'; 'Detailed Directory Service Replication' = '3e'; 'Credential Validation' = '3f'
    'Kerberos Service Ticket Operations' = '40'; 'Other Account Logon Events' = '41'; 'Kerberos Authentication Service' = '42'
  }
  $table = @{}
  foreach ($name in $ids.Keys) { $table[$name] = "0cce92$($ids[$name])-69ae-11d9-bed3-505054503030" }
  return $table
}

function Assert-AuditPolResult {
  param([AllowNull()]$Result, [Parameter(Mandatory)][string]$Name)

  if ($null -eq $Result) { throw "$Name did not return a process result." }
  if ($Result.TimedOut) { throw "$Name timed out." }
  if ($Result.OutputTruncated -or $Result.StderrTruncated) { throw "$Name produced truncated output." }
  if (-not $Result.Success) { throw "$Name exited with code $($Result.ExitCode)." }
}

function Get-AuditPolText {
  $r = Invoke-Auditpol -Arguments @('/get', '/category:*', '/r') -CaptureOutput
  Assert-AuditPolResult -Result $r -Name 'auditpol query'
  if ([string]::IsNullOrWhiteSpace([string]$r.Stdout)) { throw 'auditpol evidence query returned no CSV output.' }
  return [string]$r.Stdout
}

# The backup goes to a new file in the temporary folder, which is removed again.
function Get-AuditPolBackupText {
  $path = Join-Path ([IO.Path]::GetTempPath()) ('baselineops-auditpol-{0}.csv' -f [guid]::NewGuid().ToString('N'))
  try {
    $r = Invoke-Auditpol -Arguments @('/backup', "/file:$path") -CaptureOutput
    Assert-AuditPolResult -Result $r -Name 'auditpol backup'
    return [IO.File]::ReadAllText($path)
  } finally {
    if ([IO.File]::Exists($path)) { [IO.File]::Delete($path) }
  }
}

function ConvertFrom-AuditPolCsv {
  param([Parameter(Mandatory)][string]$Text)

  $lines = @($Text -split "`r?`n" | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
  if ($lines.Count -lt 2) { throw 'auditpol CSV has no data rows.' }
  return @($lines | Select-Object -Skip 1 | ConvertFrom-Csv -Header 'Machine', 'Target', 'Subcategory', 'Guid', 'Inclusion', 'Exclusion', 'Value' -ErrorAction Stop)
}

# System policy values by subcategory GUID. Option and SACL rows have no GUID; per-user rows name an account.
function Get-AuditPolValueTable {
  param([Parameter(Mandatory)][string]$Text)

  $values = @{}
  foreach ($row in (ConvertFrom-AuditPolCsv -Text $Text)) {
    $guid = [guid]::Empty
    if (-not [guid]::TryParse([string]$row.Guid, [ref]$guid) -or [string]$row.Target -match '\\|^\*?S-1-') { continue }
    $key = $guid.ToString('D')
    if ($values.ContainsKey($key)) { throw 'auditpol backup contains duplicate subcategory values.' }
    if ([string]$row.Value -notmatch '^[0-3]$') { throw "auditpol backup contains an unknown setting value for $key." }
    $values[$key] = [int]$row.Value
  }
  return $values
}

function Get-AuditPolicyRow {
  param([Parameter(Mandatory)]$Row, [Parameter(Mandatory)][hashtable]$Values)

  $guid = [guid]::Empty
  $name = [string]$Row.Subcategory
  if ([string]::IsNullOrWhiteSpace($name) -or [string]::IsNullOrWhiteSpace([string]$Row.Inclusion) -or -not [guid]::TryParse([string]$Row.Guid, [ref]$guid)) {
    throw 'auditpol CSV contains an invalid subcategory, GUID, or inclusion setting.'
  }
  $key = $guid.ToString('D')
  if (-not $Values.ContainsKey($key)) { throw "auditpol backup has no value for subcategory $key." }
  [pscustomobject]@{
    Category        = '(NotReported)'
    Subcategory     = $name
    SubcategoryGuid = $key
    Setting         = [string]$Row.Inclusion
    Value           = $Values[$key]
  }
}

# Throws unless the evidence is complete.
function Get-AuditPolicyEvidence {
  $rows = @(ConvertFrom-AuditPolCsv -Text (Get-AuditPolText))
  if ($rows.Count -lt 10) { throw 'auditpol CSV contains too few policy rows to be complete.' }
  $values = Get-AuditPolValueTable -Text (Get-AuditPolBackupText)
  $policies = @(foreach ($row in $rows) { Get-AuditPolicyRow -Row $row -Values $values })
  if (@($policies | Group-Object SubcategoryGuid | Where-Object Count -gt 1).Count -gt 0 -or @($policies | Group-Object Subcategory | Where-Object Count -gt 1).Count -gt 0) {
    throw 'auditpol CSV contains duplicate subcategory evidence.'
  }
  return $policies
}
