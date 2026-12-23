<#
.SYNOPSIS
Built-in checks of script 38 that need no desired state.

.DESCRIPTION
Reads the LAN Manager authentication level and the UAC switch into findings and current values.
#>

# A built-in value as a number; $null when it is absent, unreadable or of another type (each reported).
function Get-SecurityOptionsBaselineValue {
  param([string]$Path, [string]$Name, [string]$Hint, [string]$MissingCode)
  try {
    $value = Get-Reg -Path $Path -Name $Name
    $kind = Get-RegKind -Path $Path -Name $Name
  } catch {
    Add-Finding -FindingList $script:Findings -Code 'SECOPT-ReadFailed' -Severity 'Medium' -Message ("{0}\{1} could not be checked: {2}" -f $Path, $Name, $_.Exception.Message) -Extra @{ Setting = $Name } -TimestampLocal
    return $null
  }
  $script:CurrentValues.Add([pscustomobject]@{ Path = $Path; Name = $Name; Value = $value; SourceHint = $Hint }) | Out-Null
  if ($null -eq $value) {
    Add-Finding -FindingList $script:Findings -Code $MissingCode -Severity 'Info' -Message "$Name is not set (policy/default may still apply)." -TimestampLocal
    return $null
  }
  if ($kind -and $kind -ne 'DWord') {
    Add-Finding -FindingList $script:Findings -Code 'SECOPT-BaselineWrongType' -Severity 'Medium' -Message "$Name is not a REG_DWORD value, so Windows ignores it." -Extra @{ Setting = $Name } -TimestampLocal
    return $null
  }
  return [int]$value
}

function Test-SecurityOptionsLmLevel {
  $level = Get-SecurityOptionsBaselineValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name 'LmCompatibilityLevel' -Hint 'LAN Manager auth level' -MissingCode 'SECOPT-LmCompatibilityMissing'
  if ($null -ne $level -and $level -lt 3) {
    Add-Finding -FindingList $script:Findings -Code 'SECOPT-LmCompatibilityWeak' -Severity 'High' -Message ("LmCompatibilityLevel={0} is low (legacy/NTLM risk)." -f $level) -Extra @{ Level = $level; Setting = 'LmCompatibilityLevel' } -TimestampLocal
  }
}

function Test-SecurityOptionsUac {
  $enabled = Get-SecurityOptionsBaselineValue -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name 'EnableLUA' -Hint 'UAC master switch' -MissingCode 'SECOPT-UACMissing'
  if ($null -ne $enabled -and $enabled -eq 0) {
    Add-Finding -FindingList $script:Findings -Code 'SECOPT-UACDisabled' -Severity 'High' -Message 'EnableLUA=0 indicates UAC is disabled; changes may require reboot/logoff.' -Extra @{ Setting = 'EnableLUA' } -TimestampLocal
  }
}

# The built-in checks run before the changes. A finding is resolved when a second look no longer shows it; what that
# look finds instead, such as a value that cannot be read any more, is added.
function Set-SecurityOptionsBaselineResolved {
  $findings = $script:Findings
  $values = $script:CurrentValues
  $script:Findings = Get-FindingsList
  $script:CurrentValues = Get-FindingsList
  Test-SecurityOptionsLmLevel
  Test-SecurityOptionsUac
  $now = @($script:Findings | Where-Object { $_.Severity -ne 'Info' })
  $script:Findings = $findings
  $script:CurrentValues = $values

  $before = @($findings | Where-Object { $_.PSObject.Properties['Setting'] })
  foreach ($finding in $before) {
    if (@($now | Where-Object { $_.Code -eq $finding.Code -and $_.Setting -eq $finding.Setting }).Count -gt 0) { continue }
    $finding | Add-Member -NotePropertyName Resolved -NotePropertyValue $true -Force
  }
  foreach ($finding in $now) {
    if (@($before | Where-Object { $_.Code -eq $finding.Code -and $_.Setting -eq $finding.Setting }).Count -eq 0) { $findings.Add($finding) }
  }
}
