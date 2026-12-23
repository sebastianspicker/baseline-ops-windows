<#
.SYNOPSIS
Private feed, inventory, comparison and report helpers for the missing-patch check.

.DESCRIPTION
A feed that was given but cannot be used, and an inventory that cannot be read, are reported as such
and never counted as "nothing missing".
#>
$script:PatchBuildKey = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'

function Add-PatchFinding {
  param($Run, [string]$Code, [string]$Severity, [string]$Message, [hashtable]$Extra, [switch]$Failed)
  Add-Finding -FindingList $Run.Findings -Code $Code -Severity $Severity -Message $Message -Extra $Extra
  if ($Failed) { $Run.Failed = $true; $Run.Errors.Add($Message) }
}

function Test-TemplatePath {
  param([string]$Path)
  return ($Path.Trim() -match '^(?i)(PATH[/\\]TO[/\\]|<.+>$)')
}

function Get-DefaultStatePath {
  $product = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'BaselineOpsForWindows'
  return (Join-Path (Join-Path $product 'PatchReminder') 'update-reminder.json')
}

# An empty path means "use the default"; only a path that was given and is unusable is an error.
function Resolve-PatchStatePath {
  param($Run, [AllowEmptyString()][string]$Path)
  if ([string]::IsNullOrWhiteSpace($Path)) { return Get-DefaultStatePath }
  if (-not (Test-TemplatePath -Path $Path)) { return $Path }
  $default = Get-DefaultStatePath
  Add-PatchFinding -Run $Run -Code 'PATCH-StatePathUnusable' -Severity 'Medium' -Message "StatePath was not usable. Using default: $default" -Failed
  return $default
}

function ConvertTo-FeedKBId {
  param($Value)
  if ($Value -isnot [string] -or $Value.Trim() -notmatch '^KB\d+$') { throw 'a KB number must be text like "KB5031234".' }
  return $Value.Trim()
}

function Get-FeedMinimumBuild {
  param($Value)
  if ($null -eq $Value) { return $null }
  if ($Value -isnot [string] -or $Value -notmatch '^\d{4,6}(\.\d{1,6})?$') { throw 'MinimumBuild must be text like "22631.3007".' }
  if ($Value -notmatch '\.') { return [version]"$Value.0" }
  return [version]$Value
}

function ConvertFrom-FeedKB {
  param($InputObject)
  $kb = ConvertTo-FeedKBId (Get-OptionalProperty -Object $InputObject -Name 'KB')
  $isZeroDay = Get-OptionalProperty -Object $InputObject -Name 'IsZeroDay' -Default $false
  if ($isZeroDay -isnot [bool]) { throw "IsZeroDay of $kb must be true or false." }
  $title = [string](Get-OptionalProperty -Object $InputObject -Name 'Title')
  if ([string]::IsNullOrWhiteSpace($title)) { $title = 'n/a' }
  return [pscustomobject]@{
    KB           = $kb
    Title        = $title
    IsZeroDay    = $isZeroDay
    Severity     = Get-OptionalProperty -Object $InputObject -Name 'Severity'
    SupersededBy = @(Get-OptionalProperty -Object $InputObject -Name 'SupersededBy' | Where-Object { $null -ne $_ } | ForEach-Object { ConvertTo-FeedKBId $_ })
    MinimumBuild = Get-FeedMinimumBuild (Get-OptionalProperty -Object $InputObject -Name 'MinimumBuild')
  }
}

function Get-FeedEntries {
  param([string]$Path)
  $feed = Read-RequiredJsonFile -Path $Path -Label 'KB feed'
  $property = $feed.PSObject.Properties['KBs']
  if (-not $property -or $property.Value -isnot [System.Array] -or $property.Value.Count -eq 0) { throw "KB feed cannot be used: 'KBs' must be a list with at least one entry." }
  return $property.Value
}

function Import-PatchFeed {
  param($Run, [AllowEmptyString()][string]$Path)
  if ([string]::IsNullOrWhiteSpace($Path)) {
    $Run.FeedStatus = 'Missing'
    Add-PatchFinding -Run $Run -Code 'PATCH-FeedIssue' -Severity 'Low' -Message 'No KB feed was given, so no update was checked. Provide one with -KBFeedPath.'
    return @()
  }
  try { $entries = Get-FeedEntries -Path $Path }
  catch {
    $Run.FeedStatus = if (Test-Path -LiteralPath $Path) { 'InvalidOrEmpty' } else { 'Missing' }
    Add-PatchFinding -Run $Run -Code 'PATCH-FeedIssue' -Severity 'High' -Message "KB feed issue: $($_.Exception.Message)" -Failed
    return @()
  }
  $valid = @(foreach ($entry in $entries) { Read-PatchFeedEntry -Run $Run -Entry $entry })
  return @($valid | Sort-Object KB -Unique)
}

function Read-PatchFeedEntry {
  param($Run, $Entry)
  try { return ConvertFrom-FeedKB -InputObject $Entry }
  catch {
    $Run.FeedStatus = 'InvalidOrEmpty'
    Add-PatchFinding -Run $Run -Code 'PATCH-FeedEntryInvalid' -Severity 'High' -Message "KB feed entry was not checked: $($_.Exception.Message)" -Failed
  }
}

function Get-InstalledKBs {
  $ids = Get-HotFix | ForEach-Object { [string]$_.HotFixID } | Where-Object { $_ -like 'KB*' }
  return @($ids | ForEach-Object { $_.Trim() } | Sort-Object -Unique)
}

function Get-PatchHostBuild {
  param($Run)
  try {
    $version = Get-ItemProperty -LiteralPath $script:PatchBuildKey -ErrorAction Stop
    return [version]('{0}.{1}' -f $version.CurrentBuild, $version.UBR)
  } catch {
    Add-PatchFinding -Run $Run -Code 'PATCH-BuildUnknown' -Severity 'Medium' -Message "The Windows build could not be read, so MinimumBuild was not checked: $($_.Exception.Message)"
    return $null
  }
}

function Test-PatchPresent {
  param($Entry, [AllowEmptyCollection()][string[]]$Installed, $HostBuild)
  if ($Installed -contains $Entry.KB) { return $true }
  if (@($Entry.SupersededBy | Where-Object { $Installed -contains $_ }).Count -gt 0) { return $true }
  return [bool]($Entry.MinimumBuild -and $HostBuild -and $HostBuild -ge $Entry.MinimumBuild)
}

function Add-PatchGapFindings {
  param($Run)
  foreach ($kb in $Run.Missing) {
    $code, $severity, $label = if ($kb.IsZeroDay) { 'PATCH-MissingZeroDay', 'High', 'zero-day' } else { 'PATCH-MissingCritical', 'Medium', 'critical' }
    Add-PatchFinding -Run $Run -Code $code -Severity $severity -Message ("Missing {0} KB: {1} [{2}]" -f $label, $kb.KB, $kb.Title) -Extra @{ KB = $kb.KB; Title = $kb.Title; IsZeroDay = $kb.IsZeroDay }
  }
}

function Compare-PatchState {
  param($Run, [AllowEmptyCollection()][object[]]$Entries)
  try { $Run.Installed = @(Get-InstalledKBs) }
  catch {
    Add-PatchFinding -Run $Run -Code 'PATCH-InventoryFailed' -Severity 'High' -Message "Installed updates could not be read (Get-HotFix failed): $($_.Exception.Message)" -Failed
    return
  }
  $build = if (@($Entries | Where-Object { $_.MinimumBuild }).Count -gt 0) { Get-PatchHostBuild -Run $Run }
  $Run.Checked = @($Entries)
  $Run.Missing = @($Entries | Where-Object { -not (Test-PatchPresent -Entry $_ -Installed $Run.Installed -HostBuild $build) })
  Add-PatchGapFindings -Run $Run
}

function Get-PatchEventStatus {
  param($Run, [bool]$Strict)
  $zeroDays = @($Run.Missing | Where-Object { $_.IsZeroDay }).Count
  if ($zeroDays -gt 0 -or $Run.Failed -or ($Strict -and $Run.Findings.Count -gt 0)) { return [pscustomobject]@{ Id = 4906; Level = 'Error' } }
  if ($Run.Findings.Count -gt 0) { return [pscustomobject]@{ Id = 4905; Level = 'Warning' } }
  return [pscustomobject]@{ Id = 4904; Level = 'Information' }
}

function New-PatchReport {
  param($Run, [AllowEmptyString()][string]$KBFeedPath, [string]$StatePath, [bool]$Strict)
  $status = Get-PatchEventStatus -Run $Run -Strict $Strict
  return [pscustomobject]([ordered]@{
    Host               = $env:COMPUTERNAME
    Time               = (Get-Date).ToString('s')
    User               = $env:USERNAME
    KBFeedPath         = $KBFeedPath
    FeedStatus         = $Run.FeedStatus
    StatePath          = $StatePath
    StateStatus        = 'OK'
    Strict             = $Strict
    InstalledKBs       = @($Run.Installed)
    CheckedFeedKBs     = @($Run.Checked)
    CheckedFeedKBCount = @($Run.Checked).Count
    MissingCriticalKBs = @($Run.Missing | Where-Object { -not $_.IsZeroDay })
    MissingZeroDayKBs  = @($Run.Missing | Where-Object { $_.IsZeroDay })
    Errors             = @($Run.Errors)
    EventId            = $status.Id
    EventLevel         = $status.Level
  })
}

# The default file is in ProgramData, so its folder must be one that only administrators can change.
function Save-PatchState {
  param($Run, $Report)
  if ($WhatIfPreference) { return }
  $isDefault = $Report.StatePath -eq (Get-DefaultStatePath)
  try {
    if ($isDefault) { $null = Initialize-ProtectedDirectory -Path (Split-Path -Parent $Report.StatePath) -Base ([Environment]::GetFolderPath('CommonApplicationData')) }
    Save-Json -InputObject $Report -Path $Report.StatePath -Depth 12 -NoBom
  } catch {
    $Report.StateStatus = 'WriteFailed'
    # Without elevation the default folder cannot be prepared; a path the operator named must be written.
    Add-PatchFinding -Run $Run -Code 'PATCH-StateNotWritten' -Severity 'Medium' -Message "State write failed: $($_.Exception.Message)" -Failed:(-not $isDefault)
    $Report.Errors = @($Run.Errors)
  }
}

function Get-PatchMessage {
  param($Report)
  $message = "Patch Status: MissingCritical=$($Report.MissingCriticalKBs.Count), ZeroDayGaps=$($Report.MissingZeroDayKBs.Count), Checked=$($Report.CheckedFeedKBCount), FeedStatus=$($Report.FeedStatus), StateStatus=$($Report.StateStatus)"
  if ($Report.MissingZeroDayKBs.Count -gt 0) { return "$message | ZERO-DAY: $(($Report.MissingZeroDayKBs | ForEach-Object { $_.KB }) -join ', ')" }
  if ($Report.MissingCriticalKBs.Count -gt 0) { return "$message | Missing: $(($Report.MissingCriticalKBs | ForEach-Object { $_.KB }) -join ', ')" }
  return $message
}

function Get-UiStyleForLevel {
  param([ValidateSet('Information','Warning','Error')][string]$Level)
  return @{ Information = 'Ok'; Warning = 'Warn'; Error = 'Err' }[$Level]
}

function Write-PatchSection {
  param([string]$Title)
  Write-UiLine -Message '' -Style Default
  Write-UiLine -Message ('-' * 78) -Style Dim
  Write-UiLine -Message $Title -Style Title
  Write-UiLine -Message ('-' * 78) -Style Dim
}

function Write-PatchSummary {
  param($Report)
  Write-PatchSection -Title 'Summary'
  Write-UiLine -Message "Host:            $($Report.Host)" -Style Info
  Write-UiLine -Message "User:            $($Report.User)" -Style Info
  Write-UiLine -Message "Time:            $($Report.Time)" -Style Info
  Write-UiLine -Message "Installed KBs:   $($Report.InstalledKBs.Count)" -Style Info
  Write-UiLine -Message "Feed KBs:        $($Report.CheckedFeedKBCount) ($($Report.FeedStatus))" -Style Info
  Write-UiLine -Message "Missing critical: $($Report.MissingCriticalKBs.Count)" -Style Warn
  Write-UiLine -Message "Missing zero-day:  $($Report.MissingZeroDayKBs.Count)" -Style Err
  Write-UiLine -Message "Event:           $($Report.EventId) / $($Report.EventLevel)" -Style (Get-UiStyleForLevel -Level $Report.EventLevel)
  Write-UiLine -Message "State file:      $($Report.StatePath)" -Style Info
}

function Write-PatchDetails {
  param($Report)
  Write-PatchSection -Title 'Details'
  foreach ($z in $Report.MissingZeroDayKBs) { Write-UiLine -Message "ZERO-DAY: $($z.KB) [$($z.Title)]" -Style Err }
  foreach ($m in $Report.MissingCriticalKBs) { Write-UiLine -Message "Missing:  $($m.KB) [$($m.Title)]" -Style Warn }
  if (($Report.MissingZeroDayKBs.Count + $Report.MissingCriticalKBs.Count) -gt 0) { return }
  if ($Report.CheckedFeedKBCount -eq 0) { Write-UiLine -Message 'No update was checked.' -Style Warn; return }
  Write-UiLine -Message 'No critical/zero-day gaps found in the feed scope.' -Style Ok
}

function Write-PatchConsole {
  param($Report, [string]$Message)
  Write-UiLine -Message ('=' * 78) -Style Dim
  Write-UiLine -Message 'Patch Reminder' -Style Title
  Write-UiLine -Message ('=' * 78) -Style Dim
  Write-UiLine -Message $Message -Style (Get-UiStyleForLevel -Level $Report.EventLevel)
  Write-PatchSummary -Report $Report
  if ($Report.Errors.Count -gt 0) {
    Write-PatchSection -Title 'Warnings/Errors'
    foreach ($e in $Report.Errors) { Write-UiLine -Message "- $e" -Style Warn }
  }
  Write-PatchDetails -Report $Report
  Write-UiLine -Message ('=' * 78) -Style Dim
}

function Publish-PatchReport {
  param($Report, [string]$Mode)
  $null = Ensure-EventSource -Source 'PatchReminder' -Mode $Mode -WhatIf:$WhatIfPreference
  $message = Get-PatchMessage -Report $Report
  Write-HealthEvent -Id $Report.EventId -Message $message -Level $Report.EventLevel -Source 'PatchReminder'
  Write-PatchConsole -Report $Report -Message $message
}

function Invoke-PatchCheck {
  param([AllowEmptyString()][string]$KBFeedPath, [AllowEmptyString()][string]$StatePath, [bool]$Strict)
  $run = @{ Findings = (Get-FindingsList); Errors = [System.Collections.Generic.List[string]]::new(); Failed = $false; FeedStatus = 'OK'; Installed = @(); Checked = @(); Missing = @() }
  $resolved = Resolve-PatchStatePath -Run $run -Path $StatePath
  $entries = @(Import-PatchFeed -Run $run -Path $KBFeedPath)
  Compare-PatchState -Run $run -Entries $entries
  $report = New-PatchReport -Run $run -KBFeedPath $KBFeedPath -StatePath $resolved -Strict $Strict
  Save-PatchState -Run $run -Report $report
  return [pscustomobject]@{ Report = $report; Findings = $run.Findings.ToArray(); Failed = $run.Failed }
}
