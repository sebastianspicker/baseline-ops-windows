<#
.SYNOPSIS
Desired audit policy, comparison and remediation for script 33.

.DESCRIPTION
Reads the desired-policy file, resolves subcategory names to GUIDs, reports drift and applies only the
subcategories that differ. Every change is read back before it counts as done.
#>

function Convert-DesiredSettingToFlags {
  param([Parameter(Mandatory = $true)][string]$SettingString)

  $success = $false
  $failure = $false

  switch -Regex ($SettingString.Trim()) {
    '^Success and Failure$' { $success = $true;  $failure = $true;  break }
    '^Success$'             { $success = $true;  $failure = $false; break }
    '^Failure$'             { $success = $false; $failure = $true;  break }
    '^No Auditing$'         { $success = $false; $failure = $false; break }
    default { throw "Unknown setting string: '$SettingString'. Allowed: 'Success', 'Failure', 'Success and Failure', 'No Auditing'." }
  }

  [pscustomobject]@{ Success = $success; Failure = $failure; Value = ([int]$success + 2 * [int]$failure) }
}

function Get-DefaultDesiredPolicy {
  # Defaults are intentionally minimal: safe drift checks even without JSON.
  $json = @'
{
  "Logon/Logoff": {
    "Logon": "Success and Failure",
    "Special Logon": "Success"
  },
  "Account Logon": {
    "Kerberos Service Ticket Operations": "Failure",
    "Kerberos Authentication Service": "Failure"
  },
  "Policy Change": {
    "Audit Policy Change": "Success and Failure"
  }
}
'@
  $json | ConvertFrom-Json
}

# One entry per subcategory; throws when the file has another shape or an unknown setting.
function Get-DesiredAuditEntry {
  param([Parameter(Mandatory)]$Desired)

  foreach ($category in $Desired.PSObject.Properties) {
    if ($category.Value -isnot [System.Management.Automation.PSCustomObject]) {
      throw "Invalid JSON: category '$($category.Name)' is not an object."
    }
    foreach ($subcategory in $category.Value.PSObject.Properties) {
      if ($subcategory.Value -isnot [string] -or [string]::IsNullOrWhiteSpace($subcategory.Value)) {
        throw "Invalid JSON: empty setting for '$($category.Name) -> $($subcategory.Name)'."
      }
      $flags = Convert-DesiredSettingToFlags -SettingString $subcategory.Value
      [pscustomobject]@{ Category = $category.Name; Name = $subcategory.Name; Setting = $subcategory.Value; Value = $flags.Value; Guid = $null }
    }
  }
}

# The defaults apply only when no file was named.
function Import-DesiredAuditPolicy {
  param([AllowNull()][AllowEmptyString()][string]$Path, [AllowNull()][AllowEmptyString()][string]$CommonPath)

  if ($Path -and $CommonPath -and $Path -ne $CommonPath) { throw '-DesiredPolicyJson and -ConfigPath name different files.' }
  if (-not $Path) { $Path = $CommonPath }
  $json = Read-RequiredJsonFile -Path $Path -Label 'DesiredPolicyJson'
  $source = 'Json'
  if ($null -eq $json) { $source = 'Default'; $json = Get-DefaultDesiredPolicy }
  $entries = @(Get-DesiredAuditEntry -Desired $json)
  if ($entries.Count -eq 0) { throw 'DesiredPolicyJson names no subcategory.' }
  [pscustomobject]@{ Source = $source; Entries = $entries; Error = $null }
}

# English names come from the table; a localized name is resolved once against the query output.
function Resolve-DesiredAuditEntry {
  param(
    [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Entries,
    [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Policies,
    [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[object]]$Findings
  )

  $table = Get-AuditSubcategoryTable
  foreach ($entry in $Entries) {
    $entry.Guid = $table[$entry.Name]
    if (-not $entry.Guid) { $entry.Guid = [string]($Policies | Where-Object { $_.Subcategory -eq $entry.Name } | Select-Object -First 1 -ExpandProperty SubcategoryGuid) }
    if (-not $entry.Guid -or @($Policies | Where-Object { $_.SubcategoryGuid -eq $entry.Guid }).Count -eq 0) {
      Add-Finding -FindingList $Findings -Code 'AUD-DesiredNotFound' -Severity 'High' -Message ("Desired policy has '{0} -> {1}', but it was not found in auditpol output." -f $entry.Category, $entry.Name)
      $entry.Guid = $null
    }
  }
}

function Add-BasicAuditFinding {
  param([Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Policies, [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[object]]$Findings)

  $table = Get-AuditSubcategoryTable
  $checks = @(
    @{ Names = @('Logon'); Severity = 'High'; Code = 'AUD-LogonOff'; Message = 'Logon auditing is disabled (No Auditing).' },
    @{ Names = @('Kerberos Service Ticket Operations', 'Kerberos Authentication Service'); Severity = 'Medium'; Code = 'AUD-KerberosOff'; Message = 'Kerberos auditing is disabled (No Auditing).' },
    @{ Names = @('Audit Policy Change'); Severity = 'Low'; Code = 'AUD-PolicyChangeOff'; Message = 'Audit Policy Change is disabled (No Auditing).' }
  )
  foreach ($check in $checks) {
    $guids = @($check.Names | ForEach-Object { $table[$_] })
    $hits = @($Policies | Where-Object { $guids -contains $_.SubcategoryGuid })
    if ($hits.Count -eq 0) {
      Add-Finding -FindingList $Findings -Code 'AUD-ParserMiss' -Severity 'High' -Message ("Required audit subcategory is missing from complete evidence: {0}" -f ($check.Names -join ', '))
    } elseif (@($hits | Where-Object { $_.Value -ne 0 }).Count -eq 0) {
      Add-Finding -FindingList $Findings -Code $check.Code -Severity $check.Severity -Message ("{0} Subcategory='{1}'." -f $check.Message, $hits[0].Subcategory)
    }
  }
}

function Add-AuditDriftFinding {
  param(
    [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Entries,
    [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Policies,
    [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[object]]$Findings
  )

  foreach ($entry in @($Entries | Where-Object { $_.Guid })) {
    $current = $Policies | Where-Object { $_.SubcategoryGuid -eq $entry.Guid } | Select-Object -First 1
    if ($current.Value -eq $entry.Value) { continue }
    Add-Finding -FindingList $Findings -Code 'AUD-Drift' -Severity 'Medium' -Message ("Drift: '{0} -> {1}' is '{2}', expected '{3}'." -f $entry.Category, $entry.Name, $current.Setting, $entry.Setting) `
      -Extra @{ Category = $entry.Category; Subcategory = $entry.Name; SubcategoryGuid = $entry.Guid; Current = $current.Setting; CurrentValue = $current.Value; Desired = $entry.Setting }
  }
}

# Returns $true only when auditpol accepted the change; a declined change marks the drift finding as skipped.
function Set-DesiredAuditSubcategory {
  param(
    [Parameter(Mandatory)]$Drift,
    [Parameter(Mandatory)]$Cmdlet,
    [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[object]]$Findings
  )

  $flags = Convert-DesiredSettingToFlags -SettingString $Drift.Desired
  $successArg = if ($flags.Success) { '/success:enable' } else { '/success:disable' }
  $failureArg = if ($flags.Failure) { '/failure:enable' } else { '/failure:disable' }
  $subcategory = '/subcategory:{{{0}}}' -f $Drift.SubcategoryGuid
  if (-not $Cmdlet.ShouldProcess($Drift.Subcategory, ('auditpol.exe /set {0} {1} {2} (now {3})' -f $subcategory, $successArg, $failureArg, $Drift.Current))) {
    $Drift | Add-Member -NotePropertyName Skipped -NotePropertyValue $true -Force
    return $false
  }
  if ((Invoke-Auditpol -Arguments @('/set', $subcategory, $successArg, $failureArg)) -eq $true) { return $true }
  Add-Finding -FindingList $Findings -Code 'AuditPol-SetFailed' -Severity 'High' -Message ("auditpol /set failed for subcategory: {0}" -f $Drift.Subcategory)
  return $false
}

# Reads the policy again and resolves only the changes that the readback proves. Returns the policy read back.
function Confirm-DesiredAuditPolicy {
  param(
    [Parameter(Mandatory)][object[]]$Changed,
    [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[object]]$Findings
  )

  try {
    $policies = @(Get-AuditPolicyEvidence)
  } catch {
    Add-Finding -FindingList $Findings -Code 'AUD-PostRemediationEvidenceIncomplete' -Severity 'High' -Message ("Post-remediation audit evidence is incomplete: {0}" -f $_.Exception.Message)
    return
  }
  foreach ($drift in $Changed) {
    $desired = (Convert-DesiredSettingToFlags -SettingString $drift.Desired).Value
    $verified = $policies | Where-Object { $_.SubcategoryGuid -eq $drift.SubcategoryGuid } | Select-Object -First 1
    if ($verified -and $verified.Value -eq $desired) {
      $drift | Add-Member -NotePropertyName Resolved -NotePropertyValue $true -Force
    } else {
      Add-Finding -FindingList $Findings -Code 'AuditPol-PostconditionFailed' -Severity 'High' -Message ("Post-remediation policy mismatch: {0} -> {1}." -f $drift.Category, $drift.Subcategory)
    }
  }
  Set-BasicAuditResolvedFinding -Policies $policies -Findings $Findings
  return $policies
}

# "Logon auditing is disabled" and the like are resolved when the policy read back no longer shows them.
function Set-BasicAuditResolvedFinding {
  param([Parameter(Mandatory)][object[]]$Policies, [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[object]]$Findings)

  $left = Get-FindingsList
  Add-BasicAuditFinding -Policies $Policies -Findings $left
  $open = @($left | ForEach-Object { $_.Code })
  foreach ($finding in @($Findings | Where-Object { $_.Code -in 'AUD-LogonOff', 'AUD-KerberosOff', 'AUD-PolicyChangeOff' -and $open -notcontains $_.Code })) {
    $finding | Add-Member -NotePropertyName Resolved -NotePropertyValue $true -Force
  }
}

# Nothing is changed without complete evidence and a usable desired-policy file.
function Test-AuditRemediationAllowed {
  param(
    [Parameter(Mandatory)]$Desired,
    [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Policies,
    [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[object]]$Findings
  )

  if ($Policies.Count -eq 0) {
    Add-Finding -FindingList $Findings -Code 'AuditPol-IncompletePrecondition' -Severity 'Critical' -Message 'Mode=Remediate requires complete pre-remediation audit policy evidence.'
    return $false
  }
  if ($Desired.Source -ne 'Json' -or @($Desired.Entries | Where-Object { -not $_.Guid }).Count -gt 0) {
    $msg = 'Mode=Remediate requires a readable file passed with -DesiredPolicyJson whose subcategories all exist; built-in defaults cannot be remediated.'
    Write-Warning $msg
    Add-Finding -FindingList $Findings -Code 'AuditPol-NoDesiredPolicy' -Severity 'Critical' -Message $msg
    return $false
  }
  return $true
}
