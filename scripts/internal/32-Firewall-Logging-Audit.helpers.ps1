<#
.SYNOPSIS
Desired settings, profile checks and remediation for script 32.

.DESCRIPTION
Audits read the effective policy (ActiveStore). Remediation writes the local policy store, reads every value back and
reports a value that Group Policy overrides.
#>

function ConvertTo-FirewallLoggingBool {
  param([AllowNull()][object]$Value)

  if ($Value -is [bool]) { return $Value }
  switch -Regex (([string]$Value).Trim()) {
    '^(true|1|yes|y|on|enable|enabled)$' { return $true }
    '^(false|0|no|n|off|disable|disabled)$' { return $false }
  }
  return $null
}

function ConvertTo-FirewallLogSize {
  param([AllowNull()][object]$Value)

  $size = 0
  if ([int]::TryParse(([string]$Value).Trim(), [ref]$size) -and $size -ge 1 -and $size -le 32767) { return $size }
  return $null
}

# Returns the value in the type of the setting; $null when it cannot be used.
function ConvertTo-FirewallLoggingValue {
  param([Parameter(Mandatory)][string]$Name, [AllowNull()][object]$Value)

  if ($Name -eq 'LogFileName') {
    if ($Value -is [string] -and -not [string]::IsNullOrWhiteSpace($Value)) { return $Value }
  } elseif ($Name -eq 'LogMaxSizeKB') {
    return ConvertTo-FirewallLogSize -Value $Value
  } else {
    return ConvertTo-FirewallLoggingBool -Value $Value
  }
  return $null
}

function Get-FirewallLoggingDefault {
  # Defaults: Microsoft recommends >= 20480 KB, max is 32767 KB.
  $windowsRoot = [Environment]::GetFolderPath([Environment+SpecialFolder]::Windows)
  if (([string]::IsNullOrWhiteSpace($windowsRoot)) -and ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT)) { $windowsRoot = 'C:\Windows' }
  if ([string]::IsNullOrWhiteSpace($windowsRoot)) { throw 'Trusted Windows directory is unavailable.' }
  [pscustomobject]@{
    EnableDropped = $true
    EnableAllowed = $false
    LogFileName   = "{0}\System32\LogFiles\Firewall\pfirewall.log" -f $windowsRoot.TrimEnd('\')
    LogMaxSizeKB  = 20480
    Source        = 'Defaults'
  }
}

# Throws when the file or one of its values cannot be used.
function Import-FirewallLoggingFile {
  param([Parameter(Mandatory)]$Desired, [AllowNull()][AllowEmptyString()][string]$Path, [AllowNull()][AllowEmptyString()][string]$CommonPath)

  if ($Path -and $CommonPath -and $Path -ne $CommonPath) { throw '-SettingsJsonPath and -ConfigPath name different files.' }
  if (-not $Path) { $Path = $CommonPath }
  $json = Read-RequiredJsonFile -Path $Path -Label 'Settings file'
  if ($null -eq $json) { return }
  Set-FirewallLoggingFileValue -Desired $Desired -Json $json
  $Desired.Source = 'JSON'
}

function Set-FirewallLoggingFileValue {
  param([Parameter(Mandatory)]$Desired, [Parameter(Mandatory)]$Json)

  foreach ($name in 'EnableDropped', 'EnableAllowed', 'LogFileName', 'LogMaxSizeKB') {
    $raw = Get-OptionalProperty -Object $json -Name $name
    if ($null -eq $raw) { continue }
    $value = ConvertTo-FirewallLoggingValue -Name $name -Value $raw
    if ($null -eq $value) { throw "$name in the settings file has an unusable value: $raw" }
    $Desired.$name = $value
  }
}

# Returns $false when a given parameter value cannot be used.
function Set-FirewallLoggingParameterValue {
  param(
    [Parameter(Mandatory)]$Desired,
    [Parameter(Mandatory)][System.Collections.IDictionary]$Bound,
    [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[object]]$Findings
  )

  $usable = $true
  foreach ($name in 'EnableDropped', 'EnableAllowed', 'LogFileName', 'LogMaxSizeKB') {
    if (-not $Bound.ContainsKey($name) -or [string]::IsNullOrWhiteSpace([string]$Bound[$name])) { continue }
    $value = ConvertTo-FirewallLoggingValue -Name $name -Value $Bound[$name]
    if ($null -eq $value) {
      $usable = $false
      Add-Finding -FindingList $Findings -Code "FW-InvalidParam$name" -Severity 'High' -Message "$name could not be parsed: $($Bound[$name])" -TimeUtc
    } else {
      $Desired.$name = $value
      $Desired.Source = 'Params'
    }
  }
  return $usable
}

# Parameters win over the file. Usable = $false blocks every change.
function Get-FirewallLoggingDesired {
  param(
    [Parameter(Mandatory)][System.Collections.IDictionary]$Bound,
    [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[object]]$Findings
  )

  $desired = Get-FirewallLoggingDefault
  $usable = $true
  try {
    Import-FirewallLoggingFile -Desired $desired -Path ([string]$Bound['SettingsJsonPath']) -CommonPath ([string]$Bound['ConfigPath'])
  } catch {
    $usable = $false
    Add-Finding -FindingList $Findings -Code 'FW-JsonNotLoaded' -Severity 'High' -Message $_.Exception.Message -TimeUtc
  }
  if (-not (Set-FirewallLoggingParameterValue -Desired $desired -Bound $Bound -Findings $Findings)) { $usable = $false }
  [pscustomobject]@{ Settings = $desired; Usable = $usable }
}

# The firewall stores paths with %systemroot%; Windows compares both forms as the same file.
function Expand-FirewallLogPath {
  param([AllowNull()][string]$Path)

  $root = [Environment]::GetFolderPath([Environment+SpecialFolder]::Windows)
  if ([string]::IsNullOrWhiteSpace($root)) { $root = 'C:\Windows' }
  return [Environment]::ExpandEnvironmentVariables(($Path -replace '%(systemroot|windir)%', $root.TrimEnd('\').Replace('$', '$$')))
}

function Test-FirewallSettingMet {
  param([Parameter(Mandatory)][string]$Name, [AllowNull()]$Current, [AllowNull()]$Desired)

  # A larger log than wanted is never made smaller.
  if ($Name -eq 'LogMaxSizeKilobytes') { return ([int]$Current -ge [int]$Desired) }
  if ($Name -ne 'LogFileName') { return ([string]$Current -eq [string]$Desired) }
  return ((Expand-FirewallLogPath -Path $Current) -eq (Expand-FirewallLogPath -Path $Desired))
}

# The four profile settings in the text form that Set-NetFirewallProfile takes.
function Get-FirewallLoggingTarget {
  param([Parameter(Mandatory)][string]$LogFileName, [Parameter(Mandatory)][int]$MaxKB, [Parameter(Mandatory)][bool]$LogBlocked, [Parameter(Mandatory)][bool]$LogAllowed)

  [ordered]@{ LogFileName = $LogFileName; LogMaxSizeKilobytes = $MaxKB; LogBlocked = "$LogBlocked"; LogAllowed = "$LogAllowed" }
}

# All three profiles, or $null with a finding: a partial answer proves nothing.
function Get-FirewallProfileState {
  param([string]$PolicyStore, [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[object]]$Findings)

  $query = @{ ErrorAction = 'Stop' }
  if ($PolicyStore) { $query.PolicyStore = $PolicyStore }
  try {
    $rows = @(Get-NetFirewallProfile @query | Select-Object Name, Enabled, LogFileName, LogMaxSizeKilobytes, LogAllowed, LogBlocked)
    if ($rows.Count -lt 3) { throw "Only $($rows.Count) of 3 profiles were returned." }
    return $rows
  } catch {
    Add-Finding -FindingList $Findings -Code 'FW-QueryFailed' -Severity 'High' -Message ("Firewall profiles could not be checked: {0}" -f $_.Exception.Message) -TimeUtc
  }
}

function Add-FirewallProfileFinding {
  param($ProfileState, $Desired, [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[object]]$Findings)

  $name = $ProfileState.Name
  if ([string]$ProfileState.Enabled -ne 'True') {
    Add-Finding -FindingList $Findings -Code 'FW-ProfileDisabled' -Severity 'High' -Message ("Firewall profile '" + $name + "' is disabled (Enabled=False).") -Extra @{ Profile = $name } -TimeUtc
  }
  if ([string]::IsNullOrWhiteSpace($ProfileState.LogFileName)) {
    Add-Finding -FindingList $Findings -Code 'FW-LogPathEmpty' -Severity 'Medium' -Message ("Firewall profile '" + $name + "' has an empty LogFileName.") -Extra @{ Profile = $name } -TimeUtc
  } elseif (-not (Test-FirewallSettingMet -Name 'LogFileName' -Current $ProfileState.LogFileName -Desired $Desired.LogFileName)) {
    Add-Finding -FindingList $Findings -Code 'FW-LogPathMismatch' -Severity 'Low' -Message ("Firewall profile '" + $name + "' LogFileName='" + $ProfileState.LogFileName + "', desired='" + $Desired.LogFileName + "'.") -Extra @{ Profile = $name; Current = $ProfileState.LogFileName; Desired = $Desired.LogFileName } -TimeUtc
  }
  if (-not (Test-FirewallSettingMet -Name 'LogMaxSizeKilobytes' -Current $ProfileState.LogMaxSizeKilobytes -Desired $Desired.LogMaxSizeKB)) {
    Add-Finding -FindingList $Findings -Code 'FW-LogSizeTooSmall' -Severity 'Medium' -Message ("Firewall profile '" + $name + "' has LogMaxSizeKilobytes=" + $ProfileState.LogMaxSizeKilobytes + "KB (wanted >= " + $Desired.LogMaxSizeKB + "KB).") -Extra @{ Profile = $name; Size = $ProfileState.LogMaxSizeKilobytes } -TimeUtc
  }
  Add-FirewallLogSwitchFinding -ProfileState $ProfileState -Desired $Desired -Findings $Findings
}

function Add-FirewallLogSwitchFinding {
  param($ProfileState, $Desired, [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[object]]$Findings)

  foreach ($switch in @(@('LogBlocked', 'EnableDropped'), @('LogAllowed', 'EnableAllowed'))) {
    $current = $ProfileState.($switch[0])
    $wanted = $Desired.($switch[1])
    if (([string]$current -eq 'True') -eq [bool]$wanted) { continue }
    Add-Finding -FindingList $Findings -Code "FW-$($switch[0])Mismatch" -Severity 'Low' -Message ("Firewall profile '" + $ProfileState.Name + "' $($switch[0])=" + $current + ", desired=" + $wanted + ".") -Extra @{ Profile = $ProfileState.Name; Current = $current; Desired = $wanted } -TimeUtc
  }
}

function Test-FirewallLogPathAllowed {
  param([string]$Path)
  # The firewall service expands the stored string with its own environment, so only machine-fixed variables are allowed.
  if (($Path -replace '%(systemroot|windir)%', '') -match '%') { return $false }
  $expanded = [Environment]::ExpandEnvironmentVariables($Path)
  # drive-rooted local path; a further ':' (stream), wildcard or '..' segment, or a trailing separator is refused
  if ($expanded -notmatch '^[A-Za-z]:\\[^:<>"|?*]*[^\\/:<>"|?*]$') { return $false }
  return ($expanded.Replace('/', '\') -notmatch '(^|\\)\.\.?(\\|$)')
}

# A settings file must not decide where an elevated run creates folders.
function Test-FirewallLogFolderIsDefault {
  param([Parameter(Mandatory)][string]$Path)
  $folder = Split-Path -Path (Expand-FirewallLogPath -Path $Path) -Parent
  return ($folder -eq (Split-Path -Path (Get-FirewallLoggingDefault).LogFileName -Parent))
}

# Returns $true when the desired path is refused; otherwise creates the log folder if needed.
function Initialize-FirewallLogPath {
  param(
    [Parameter(Mandatory)][string]$Path,
    [bool]$FromSettings,
    [Parameter(Mandatory)]$Cmdlet,
    [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[object]]$Findings
  )

  $refusal = Get-FirewallLogPathRefusal -Path $Path -FromSettings $FromSettings
  if ($refusal) {
    Add-Finding -FindingList $Findings -Code 'FW-LogPathNotAllowed' -Severity 'High' -Message $refusal -TimeUtc
    return $true
  }
  $logDir = Split-Path -Path ([Environment]::ExpandEnvironmentVariables($Path)) -Parent
  if (-not $logDir -or (Test-Path -LiteralPath $logDir)) { return $false }
  # Without the folder, the firewall would stop logging. A preview goes on to show the other changes.
  if (-not $Cmdlet.ShouldProcess($logDir, 'Create firewall log directory')) { return (-not $WhatIfPreference) }
  if (-not (New-FirewallLogFolder -Path $logDir -Findings $Findings)) { return $true }
  if (-not (Test-FirewallLogFolderIsDefault -Path $Path)) {
    Add-Finding -FindingList $Findings -Code 'FW-LogFolderAccess' -Severity 'Low' -Message "The log folder '$logDir' is new. The firewall service (NT SERVICE\mpssvc) needs write access to it; check that the log file appears." -TimeUtc
  }
  return $false
}

# The reason why the path cannot be used; $null when it can.
function Get-FirewallLogPathRefusal {
  param([Parameter(Mandatory)][string]$Path, [bool]$FromSettings)

  if (-not (Test-FirewallLogPathAllowed -Path $Path)) {
    return ("Desired LogFileName '{0}' is not a local absolute file path; the log path was not changed." -f $Path)
  }
  if ($FromSettings -and -not (Test-FirewallLogFolderIsDefault -Path $Path)) {
    return ("The settings file names the log path '{0}' outside the Windows firewall log folder; the log path was not changed. Pass -LogFileName to use another folder." -f $Path)
  }
  return $null
}

function New-FirewallLogFolder {
  param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[object]]$Findings)

  $reason = 'unknown reason'
  try { $created = Ensure-Directory -Path $Path -ErrorAction Stop } catch { $created = $false; $reason = $_.Exception.Message }
  if (-not $created) {
    Add-Finding -FindingList $Findings -Code 'FW-LogFolderNotCreated' -Severity 'High' -Message "The log folder '$Path' could not be created, so the log path was not changed: $reason" -TimeUtc
  }
  return $created
}

function Set-ProfileLoggingIfNeeded {
  [CmdletBinding(SupportsShouldProcess = $true)]
  param(
    [Parameter(Mandatory)][string]$ProfileName,
    [Parameter(Mandatory)][string]$DesiredLogFileName,
    [Parameter(Mandatory)][int]$DesiredMaxKB,
    [Parameter(Mandatory)][bool]$DesiredLogBlocked,
    [Parameter(Mandatory)][bool]$DesiredLogAllowed,
    [hashtable]$RunState
  )

  $current = Get-NetFirewallProfile -Name $ProfileName -ErrorAction Stop
  $target = Get-FirewallLoggingTarget -LogFileName $DesiredLogFileName -MaxKB $DesiredMaxKB -LogBlocked $DesiredLogBlocked -LogAllowed $DesiredLogAllowed
  if ($RunState['LogPathRejected']) { $target.Remove('LogFileName') }
  foreach ($setting in @($target.Keys)) {
    if (Test-FirewallSettingMet -Name $setting -Current $current.$setting -Desired $target[$setting]) { continue }
    if (-not $PSCmdlet.ShouldProcess($ProfileName, "Set firewall $setting from '$($current.$setting)' to '$($target[$setting])'")) { continue }
    $change = @{ Name = $ProfileName; $setting = $target[$setting] }
    try {
      Set-NetFirewallProfile @change -ErrorAction Stop
    } catch {
      Add-Finding -FindingList $RunState['Findings'] -Code 'FW-ChangeFailed' -Severity 'High' -Message ("Setting $setting of profile '$ProfileName' failed: {0}" -f $_.Exception.Message) -TimeUtc
    }
  }
}

# Changes each profile on its own, so that one refused profile does not stop the others.
function Invoke-FirewallLoggingRemediation {
  param(
    [Parameter(Mandatory)]$Desired,
    [Parameter(Mandatory)]$Cmdlet,
    [Parameter(Mandatory)][hashtable]$RunState
  )

  $RunState.LogPathRejected = Initialize-FirewallLogPath -Path $Desired.LogFileName -FromSettings (-not $RunState['LogFileGiven']) -Cmdlet $Cmdlet -Findings $RunState.Findings
  if (-not $Cmdlet.ShouldProcess($env:COMPUTERNAME, 'Configure Windows Firewall logging (per profile)')) { return }
  foreach ($profileName in @('Domain', 'Private', 'Public')) {
    try {
      Set-ProfileLoggingIfNeeded -ProfileName $profileName -DesiredLogFileName $Desired.LogFileName -DesiredMaxKB ([int]$Desired.LogMaxSizeKB) `
        -DesiredLogBlocked ([bool]$Desired.EnableDropped) -DesiredLogAllowed ([bool]$Desired.EnableAllowed) -RunState $RunState
    } catch {
      Add-Finding -FindingList $RunState.Findings -Code 'FW-ChangeFailed' -Severity 'High' -Message ("Profile '$profileName' could not be read before the change: {0}" -f $_.Exception.Message) -TimeUtc
    }
  }
  Confirm-FirewallLogging -Desired $Desired -RunState $RunState
}

# Compares the local store and the effective policy with the target after the change.
function Confirm-FirewallLogging {
  param([Parameter(Mandatory)]$Desired, [Parameter(Mandatory)][hashtable]$RunState)

  $local = @(Get-FirewallProfileState -Findings $RunState.Findings)
  $active = @(Get-FirewallProfileState -PolicyStore 'ActiveStore' -Findings $RunState.Findings)
  if ($local.Count -eq 0 -or $active.Count -eq 0) { return }
  $target = Get-FirewallLoggingTarget -LogFileName $Desired.LogFileName -MaxKB $Desired.LogMaxSizeKB -LogBlocked $Desired.EnableDropped -LogAllowed $Desired.EnableAllowed
  if ($RunState.LogPathRejected) { $target.Remove('LogFileName') }
  foreach ($row in $local) {
    $effective = $active | Where-Object { $_.Name -eq $row.Name } | Select-Object -First 1
    Add-FirewallReadbackFinding -Local $row -Effective $effective -Target $target -Findings $RunState.Findings
  }
}

function Add-FirewallReadbackFinding {
  param($Local, $Effective, [System.Collections.IDictionary]$Target, [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[object]]$Findings)

  foreach ($setting in @($Target.Keys)) {
    if (-not (Test-FirewallSettingMet -Name $setting -Current $Local.$setting -Desired $Target[$setting])) {
      Add-Finding -FindingList $Findings -Code 'FW-ChangeNotApplied' -Severity 'High' -Message ("Profile '$($Local.Name)': $setting is still '$($Local.$setting)' in the local policy.") -TimeUtc
    } elseif (-not (Test-FirewallSettingMet -Name $setting -Current $Effective.$setting -Desired $Target[$setting])) {
      Add-Finding -FindingList $Findings -Code 'FW-PolicyOverride' -Severity 'Medium' -Message ("Profile '$($Local.Name)': Group Policy overrides $setting; the effective value is '$($Effective.$setting)', not '$($Target[$setting])'.") -TimeUtc
    }
  }
}

# Remediate only: a logging finding whose after-state now matches the desired setting is resolved.
function Test-FirewallLoggingFindingFixed {
  param([string]$Code, $Row, $Desired)
  switch ($Code) {
    'FW-LogPathEmpty'       { return (Test-FirewallSettingMet -Name 'LogFileName' -Current $Row.LogFileName -Desired $Desired.LogFileName) }
    'FW-LogPathMismatch'    { return (Test-FirewallSettingMet -Name 'LogFileName' -Current $Row.LogFileName -Desired $Desired.LogFileName) }
    'FW-LogSizeTooSmall'    { return (Test-FirewallSettingMet -Name 'LogMaxSizeKilobytes' -Current $Row.LogMaxSizeKilobytes -Desired $Desired.LogMaxSizeKB) }
    'FW-LogBlockedMismatch' { return (([string]$Row.LogBlocked -eq 'True') -eq [bool]$Desired.EnableDropped) }
    'FW-LogAllowedMismatch' { return (([string]$Row.LogAllowed -eq 'True') -eq [bool]$Desired.EnableAllowed) }
  }
  return $false
}

function Set-FirewallLoggingResolvedFindings {
  param($FindingList, $After, $Desired)
  foreach ($finding in @($FindingList | Where-Object { $_.PSObject.Properties['Profile'] })) {
    $row = @($After | Where-Object { $_.Name -eq $finding.Profile }) | Select-Object -First 1
    if ($row -and (Test-FirewallLoggingFindingFixed -Code ([string]$finding.Code) -Row $row -Desired $Desired)) {
      $finding | Add-Member -NotePropertyName Resolved -NotePropertyValue $true -Force
    }
  }
}

function Test-FirewallLoggingRunFailed {
  param([Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[object]]$Findings)

  $codes = @('FW-QueryFailed', 'FW-ChangeFailed', 'FW-ChangeNotApplied', 'FW-LogPathNotAllowed', 'FW-LogFolderNotCreated', 'FW-FailOnHigh')
  return [bool](@($Findings | Where-Object { $codes -contains $_.Code }).Count)
}
