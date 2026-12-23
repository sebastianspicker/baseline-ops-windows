#requires -version 5.1
<#
.SYNOPSIS
  Provides private LAPS hygiene phases.
.DESCRIPTION
  Preserves policy precedence, rotation decisions, diagnostics, and result reporting for the public capability.
#>

function Get-LapsDefaultConfig {
  return [pscustomobject]@{
    EventLog = [pscustomobject]@{
      Enabled = $true
      OkEventId = 3400
      WarnEventId = 3410
    }
    PolicyDefaults = [pscustomobject]@{
      PasswordAgeDays = 30
    }
    Remediation = [pscustomobject]@{
      SleepAfterRotateSec = 3
      CollectDiagnosticsOnFail = $true
    }
    Console = [pscustomobject]@{
      Enabled = $true
      ShowConfigPath = $false
      Width = 60
    }
  }
}
function Set-LapsFixedConfig {
  param($Config)
  $Config.EventLog | Add-Member -NotePropertyMembers @{ Source = 'LAPS-Hygiene'; LogName = 'Application' } -Force
  $folder = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'BaselineOpsForWindows/LapsDiagnostics'
  $Config.Remediation | Add-Member -NotePropertyName DiagnosticsFolder -NotePropertyValue $folder -Force
}
function Initialize-LapsConfiguration {
  param($RunState)
  $RunState.Config = Get-LapsDefaultConfig
  try {
    $given = Read-RequiredJsonFile -Path $RunState.ConfigPath
    if ($given) {
      $null = Merge-ConfigObject -Base $RunState.Config -Override $given
      $RunState.ignoredKeys = @(Get-LapsIgnoredConfigKey -Override $given)
    }
  }
  catch {
    $RunState.configError = $_.Exception.Message
    $RunState.Config = Get-LapsDefaultConfig
  }
  Set-LapsFixedConfig -Config $RunState.Config
  # Clamp values
  if ($RunState.MinDaysBeforeRotate -lt 0) {
    $RunState.MinDaysBeforeRotate = 0
  }
  if ([int]$RunState.Config.PolicyDefaults.PasswordAgeDays -lt 1) {
    $RunState.Config.PolicyDefaults.PasswordAgeDays = 30
  }
  if ([int]$RunState.Config.Remediation.SleepAfterRotateSec -lt 0) {
    $RunState.Config.Remediation.SleepAfterRotateSec = 0
  }
  if ([int]$RunState.Config.Console.Width -lt 40) {
    $RunState.Config.Console.Width = 60
  }
}
function ConvertTo-LapsTextBool {
  param($Value, [bool]$Default)
  $s = [string]$Value
  switch ($s.Trim().ToLowerInvariant()) {
    'true' {
      return $true
    }
    'false' {
      return $false
    }
    'yes' {
      return $true
    }
    'no' {
      return $false
    }
    '1' {
      return $true
    }
    '0' {
      return $false
    }
    default {
      return $Default
    }
  }
}
function Initialize-LapsResult {
  param($RunState)
  if ($RunState.Config.EventLog.Enabled -and -not $RunState.configError) {
    $null = Ensure-EventSource -Source $RunState.Config.EventLog.Source -LogName $RunState.Config.EventLog.LogName -Mode $Mode -WhatIf:$WhatIfPreference
  }
  $script:Findings = Get-FindingsList
  foreach ($name in @($RunState.ignoredKeys)) {
    Add-Finding -FindingList $script:Findings -Code 'LAPS-ConfigValueIgnored' -Severity 'Low' -Message "The configuration value $name is ignored; the fixed value is used."
  }
  $RunState.reasonsList = New-Object System.Collections.Generic.List[string]
  $RunState.result = [pscustomobject]@{
    TimestampUtc = (Get-Date).ToUniversalTime()
    Remediate = [bool]$RunState.Remediate
    MinDaysBeforeRotate = [int]$RunState.MinDaysBeforeRotate
    PolicyType = 'None'
    PolicyMechanism = 'n/a'
    PolicyRoot = 'n/a'
    ManagedAccount = $null
    ManagedAccountExists = $false
    ManagedAccountEnabled = $false
    PasswordLastSet = $null
    PasswordAgeDays = $null
    PolicyPasswordAgeDays = $null
    ThresholdDays = $null
    PasswordComplexity = $null
    BackupDirectoryRaw = $null
    BackupDirectory = '(n/a)'
    AADJoined = $false
    ADJoined = $false
    NeedsRotate = $false
    Rotated = $false
    RotationMethod = '(n/a)'
    RotationError = $null
    DiagnosticsCollected = $false
    DiagnosticsInfo = $null
    OkOverall = $false
    Reasons = @()
  }
}
function Initialize-LapsPolicyState {
  param($RunState)
  $RunState.active = Get-ActiveLapsPolicy
  $RunState.policyType = 'None'
  $RunState.mechanism = 'n/a'
  $RunState.rootPath = 'n/a'
  $RunState.policyObj = $null
  if ($RunState.active) {
    $RunState.policyType = [string]$RunState.active.Type
    $RunState.mechanism = [string]$RunState.active.Mechanism
    $RunState.rootPath = [string]$RunState.active.RootPath
    $RunState.policyObj = $RunState.active.Policy
  }
  $RunState.result.PolicyType = $RunState.policyType
  $RunState.result.PolicyMechanism = $RunState.mechanism
  $RunState.result.PolicyRoot = $RunState.rootPath
  $RunState.isWin = ($RunState.policyType -eq 'WindowsLAPS')
  $RunState.isLeg = ($RunState.policyType -eq 'LegacyLAPS')
  $RunState.result.PolicyPasswordAgeDays = Get-PolicyPasswordAgeDays -PolicyType $RunState.policyType -PolicyObject $RunState.policyObj -DefaultAgeDays $RunState.Config.PolicyDefaults.PasswordAgeDays
  $RunState.result.PasswordComplexity = Get-PolicyComplexity -PolicyObject $RunState.policyObj
  $RunState.result.ManagedAccount = Get-ManagedAdminAccountName -PolicyType $RunState.policyType -PolicyObject $RunState.policyObj
}
function Initialize-LapsAccountState {
  param($RunState)
  $RunState.adminInfo = Get-LocalAdminInfo -Name $RunState.result.ManagedAccount
  $RunState.result.ManagedAccountExists = [bool]$RunState.adminInfo.Exists
  $RunState.result.ManagedAccountEnabled = [bool]$RunState.adminInfo.Enabled
  $RunState.result.PasswordLastSet = $RunState.adminInfo.PasswordLastSet
  if ($RunState.adminInfo.PasswordLastSet) {
    try {
      $RunState.result.PasswordAgeDays = [math]::Floor((New-TimeSpan -Start $RunState.adminInfo.PasswordLastSet -End (Get-Date)).TotalDays)
    }
    catch {
      <# best-effort: date arithmetic may fail on invalid timestamps #> $RunState.result.PasswordAgeDays = $null
    }
  }
  $RunState.result.AADJoined = Get-AADJoin
  $RunState.result.ADJoined = Get-ADJoin
  if ($null -eq $RunState.result.AADJoined -or $null -eq $RunState.result.ADJoined) {
    Add-Finding -FindingList $script:Findings -Code 'LAPS-JoinStateUnknown' -Severity 'Low' -Message 'The directory join state could not be checked.'
  }
  if ($RunState.isWin) {
    $bd = Get-WindowsLapsBackupDirectory -PolicyObject $RunState.policyObj
    $RunState.result.BackupDirectoryRaw = $bd
    $RunState.result.BackupDirectory = Convert-BackupDirectoryToText -BackupDirectory $bd
  }
  if ($null -ne $RunState.result.PolicyPasswordAgeDays) {
    $RunState.result.ThresholdDays = [math]::Max(0, ([int]$RunState.result.PolicyPasswordAgeDays - [int]$RunState.MinDaysBeforeRotate))
  }
}
function Set-LapsRotationRequirement {
  param($RunState)
  if (-not $RunState.active) {
    $RunState.reasonsList.Add("No LAPS policy detected")
  }
  else {
    if ($RunState.adminInfo.Source -eq 'unreadable') {
      $RunState.reasonsList.Add("Managed admin account could not be checked: $($RunState.result.ManagedAccount)")
    }
    elseif (-not $RunState.result.ManagedAccountExists) {
      $RunState.reasonsList.Add("Managed admin account not found: $($RunState.result.ManagedAccount)")
      $RunState.result.NeedsRotate = $true
    }
    Set-LapsPasswordRotationRequirement -RunState $RunState
    if ($RunState.isWin -and ($null -eq $RunState.result.BackupDirectoryRaw -or $RunState.result.BackupDirectoryRaw -eq 0)) {
      $RunState.reasonsList.Add("BackupDirectory is not configured or disabled")
      Add-Finding -FindingList $script:Findings -Code 'LAPS-MissingBackup' -Severity 'High' -Message "Windows LAPS backup directory is not configured or is disabled."
    }
  }
}
function Set-LapsPasswordRotationRequirement {
  param($RunState)
  if ($null -eq $RunState.result.PasswordAgeDays) {
    $RunState.reasonsList.Add("PasswordLastSet unknown (source=$($RunState.adminInfo.Source))")
    if ($RunState.isWin) {
      $RunState.result.NeedsRotate = $true
    }
  }
  else {
    if ($null -ne $RunState.result.ThresholdDays -and $RunState.result.PasswordAgeDays -ge $RunState.result.ThresholdDays) {
      $RunState.reasonsList.Add("Password age $($RunState.result.PasswordAgeDays) d >= threshold $($RunState.result.ThresholdDays) d")
      $RunState.result.NeedsRotate = $true
    }
  }
}
function Invoke-LapsRotation {
  param($RunState)
  if ($RunState.result.NeedsRotate -and $RunState.Remediate -and $RunState.isWin) {
    Start-LapsRotation -RunState $RunState
  }
}
function Start-LapsRotation {
  param($RunState)
  if (-not $script:__EntryCmdlet.ShouldProcess($env:COMPUTERNAME, 'Rotate LAPS password')) {
    $RunState.result.RotationMethod = 'WhatIf'
    return
  }
  $tmp = @(Try-RotateWindowsLAPS -DoIt)
  $RunState.result.RotationMethod = if ($tmp.Count -ge 2) {
    [string]$tmp[1]
  }
  else {
    ''
  }
  if (($tmp.Count -ge 1) -and [bool]$tmp[0]) {
    Update-LapsPostRotationState -RunState $RunState
  }
  else {
    Set-LapsRotationFailed -RunState $RunState -Message $RunState.result.RotationMethod
  }
}
function Set-LapsRotationFailed {
  param($RunState, [string]$Message)
  $RunState.failed = $true
  $RunState.result.RotationError = $Message
  $RunState.reasonsList.Add("Password rotation failed: $Message")
  Invoke-LapsFailureDiagnostics -RunState $RunState
}
function Invoke-LapsFailureDiagnostics {
  param($RunState)
  $folder = $RunState.Config.Remediation.DiagnosticsFolder
  if ($RunState.Config.Remediation.CollectDiagnosticsOnFail -and $script:__EntryCmdlet.ShouldProcess($folder, 'Write LAPS diagnostics')) {
    $dtmp = @(Try-CollectLapsDiagnostics -DoIt -OutputFolder $folder)
    $RunState.result.DiagnosticsCollected = ($dtmp.Count -ge 1) -and ([bool]$dtmp[0])
    $RunState.result.DiagnosticsInfo = if ($dtmp.Count -ge 2) {
      [string]$dtmp[1]
    }
    else {
      ''
    }
  }
}
function Update-LapsPostRotationState {
  param($RunState)
  Start-Sleep -Seconds $RunState.Config.Remediation.SleepAfterRotateSec
  $before = $RunState.result.PasswordLastSet
  $adminInfo2 = Get-LocalAdminInfo -Name $RunState.result.ManagedAccount
  # A cmdlet that returns is no proof: policy processing rotates only when it considers the password due.
  if (-not $adminInfo2.PasswordLastSet -or $adminInfo2.PasswordLastSet -eq $before) {
    Set-LapsRotationFailed -RunState $RunState -Message "the password date did not change after $($RunState.result.RotationMethod)"
    return
  }
  $RunState.result.Rotated = $true
  $RunState.result.PasswordLastSet = $adminInfo2.PasswordLastSet
  try {
    $RunState.result.PasswordAgeDays = [math]::Floor((New-TimeSpan -Start $adminInfo2.PasswordLastSet -End (Get-Date)).TotalDays)
  }
  catch {
    Write-Verbose ("Post-rotation password age calculation failed: {0}" -f $_.Exception.Message)
  }
}
function Set-LapsOverallStatus {
  param($RunState)
  $RunState.ok = Test-LapsBaseHealth -RunState $RunState
  . Set-LapsLegacyRemediationStatus -RunState $RunState
  $RunState.result.OkOverall = $RunState.ok
  if (-not $RunState.result.OkOverall) {
    $RunState.result.Reasons = @($RunState.reasonsList)
    Add-Finding -FindingList $script:Findings -Code 'LAPS-NotCompliant' -Severity 'Medium' -Message "LAPS health check failed: $([string]::Join('; ', $RunState.result.Reasons))" -Extra @{ Reasons = $RunState.result.Reasons }
  }
}
function Set-LapsLegacyRemediationStatus {
  param($RunState)
  if ($RunState.Remediate -and $RunState.isLeg -and $RunState.result.NeedsRotate) {
    $RunState.ok = $false
    $RunState.reasonsList.Add("Remediation for Legacy LAPS is not implemented")
  }
}
function Write-LapsHealthEvent {
  param($RunState)
  # Event log (best effort)
  $eventMessage = @(
    "LAPS Hygiene",
    "PolicyType=$($RunState.result.PolicyType) Mechanism=$($RunState.result.PolicyMechanism) Root=$($RunState.result.PolicyRoot)",
    "Account=$($RunState.result.ManagedAccount) Exists=$($RunState.result.ManagedAccountExists) Enabled=$($RunState.result.ManagedAccountEnabled)",
    "PasswordLastSet=$(To-Iso $RunState.result.PasswordLastSet) AgeDays=$(if ($null -ne $RunState.result.PasswordAgeDays) { $RunState.result.PasswordAgeDays } else { 'n/a' })",
    "PolicyAgeDays=$($RunState.result.PolicyPasswordAgeDays) MinDaysBeforeRotate=$($RunState.result.MinDaysBeforeRotate) ThresholdDays=$(if ($null -ne $RunState.result.ThresholdDays) { $RunState.result.ThresholdDays } else { 'n/a' })",
    "BackupDirectory=$($RunState.result.BackupDirectory)",
    "Joined: AAD=$($RunState.result.AADJoined) AD=$($RunState.result.ADJoined)",
    "NeedsRotate=$($RunState.result.NeedsRotate) Remediate=$($RunState.result.Remediate) Rotated=$($RunState.result.Rotated) Via=$($RunState.result.RotationMethod)",
    "OkOverall=$($RunState.result.OkOverall)",
    "Reasons=$([string]::Join('; ', @($RunState.result.Reasons)))"
  ) -join "`r`n"
  if ($RunState.Config.EventLog.Enabled) {
    $eventId = $RunState.Config.EventLog.WarnEventId
    $eventLevel = 'Warning'
    if ($RunState.result.OkOverall) {
      $eventId = $RunState.Config.EventLog.OkEventId
      $eventLevel = 'Information'
    }
    $null = Try-WriteHealthEvent -Enabled $RunState.Config.EventLog.Enabled -Id $eventId -Msg $eventMessage -Level $eventLevel -Source $RunState.Config.EventLog.Source -LogName $RunState.Config.EventLog.LogName
  }
}
function Invoke-LapsHygiene {
  param($RunState)
  # --------------------------- Main --------------------------------------------------
  . Initialize-LapsResult -RunState $RunState
  try {
    if ($RunState.configError) { throw $RunState.configError }
    . Initialize-LapsPolicyState -RunState $RunState
    . Initialize-LapsAccountState -RunState $RunState
    . Set-LapsRotationRequirement -RunState $RunState
    . Invoke-LapsRotation -RunState $RunState
    . Set-LapsOverallStatus -RunState $RunState
  }
  catch {
    $RunState.result.OkOverall = $false
    $RunState.failed = $true
    $msg = "Unhandled error: $($_.Exception.Message)"
    $RunState.reasonsList.Add($msg)
    Add-Finding -FindingList $script:Findings -Code 'LAPS-Error' -Severity 'High' -Message $msg
  }
  $RunState.result.Reasons = @($RunState.reasonsList)
  Write-LapsHealthEvent -RunState $RunState
  if ($RunState.Config.Console.Enabled) { Write-LapsConsole -RunState $RunState }
}

function Test-LapsBaseHealth {
  param($RunState)
  if (-not $RunState.active) {
    return $false
  }
  if ($RunState.isWin -and ($null -eq $RunState.result.BackupDirectoryRaw -or $RunState.result.BackupDirectoryRaw -eq 0)) {
    return $false
  }
  return (Test-LapsPasswordHealth -Result $RunState.result)
}
function Test-LapsPasswordHealth {
  param($Result)
  # An unknown password date could not be checked, which is not healthy either.
  if (-not $Result.ManagedAccountExists -or $null -eq $Result.PasswordAgeDays) {
    return $false
  }
  return (-not $Result.NeedsRotate -or $Result.Rotated)
}

function New-LapsRunState {
  param([hashtable]$Inputs)
  $state = @{
    result = $null
    reasonsList = $null
    isWin = $null
    isLeg = $null
    ok = $null
    active = $null
    policyType = $null
    mechanism = $null
    rootPath = $null
    policyObj = $null
    adminInfo = $null
    Remediate = $null
    MinDaysBeforeRotate = $null
    ConfigPath = $null
    Config = $null
    rotateStyle = $null
    configError = $null
    ignoredKeys = @()
    failed = $false
  }
  foreach ($key in $Inputs.Keys) { $state[$key] = $Inputs[$key] }
  return $state
}
