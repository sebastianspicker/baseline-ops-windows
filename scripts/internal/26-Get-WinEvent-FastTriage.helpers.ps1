#requires -version 5.1
<#
.SYNOPSIS
Capability-private presentation and normalization helpers.

.DESCRIPTION
Provides bounded helper functions loaded by the matching public capability
after repository bootstrap and trust validation complete.
#>

function Get-LevelColor {
  [CmdletBinding()]
  param([AllowNull()][string]$LevelDisplayName)

  switch ($LevelDisplayName) {
    'Critical'     { 'Magenta' }
    'Error'        { 'Red' }
    'Warning'      { 'Yellow' }
    'Information'  { 'Gray' }
    'Verbose'      { 'DarkGray' }
    default        { 'Gray' }
  }
}

# Keys of the configuration file fill in what the command line does not give. An unusable file or value throws.
function Import-TriageConfig {
  param([AllowNull()][AllowEmptyString()][string]$Path, [Parameter(Mandatory)][System.Collections.IDictionary]$BoundParameters)

  $config = Read-RequiredJsonFile -Path $Path
  if ($null -eq $config) { return }
  foreach ($property in $config.PSObject.Properties) {
    if (-not $BoundParameters.ContainsKey($property.Name) -and $null -ne $property.Value) {
      Set-TriageSetting -Name $property.Name -Value $property.Value
    }
  }
}

function Set-TriageSetting {
  param([string]$Name, $Value)

  switch ($Name) {
    { $_ -in 'HoursBack','MaxEvents','CollapseTop' } {
      $maximum = @{ HoursBack = 24*365; MaxEvents = 1000000; CollapseTop = 50 }[$Name]
      Set-Variable -Name $Name -Scope Script -Value (ConvertTo-ConfigNumber -Name $Name -Value $Value -Maximum $maximum)
    }
    { $_ -in 'Level','Id' } { Set-TriageNumberList -Name $Name -Value $Value }
    { $_ -in 'LogName','ProviderName' } { Set-TriageText -Name $Name -Value $Value }
    { $_ -in 'Deduplicate','Collapse','NormalizeMessage','Quiet','NoColor' } { Set-TriageFlag -Name $Name -Value $Value }
    'ExportPath' { Write-Info 'Ignoring config ExportPath; provide the output location explicitly with -ExportPath.' }
  }
}

function Set-TriageNumberList {
  param([string]$Name, $Value)

  $maximum = @{ Level = 5; Id = 65535 }[$Name]
  $numbers = @(foreach ($item in @($Value)) { ConvertTo-ConfigNumber -Name $Name -Value $item -Maximum $maximum })
  if ($numbers.Count -gt 0) { Set-Variable -Name $Name -Scope Script -Value $numbers }
}

function Set-TriageText {
  param([string]$Name, $Value)

  $texts = @(@($Value) | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) } | ForEach-Object { [string]$_ })
  if ($texts.Count -eq 0) { return }
  if ($Name -eq 'LogName') { $script:LogName = $texts[0] } else { $script:ProviderName = $texts }
}

function Set-TriageFlag {
  param([string]$Name, $Value)

  $flag = $false
  if (-not [bool]::TryParse([string]$Value, [ref]$flag)) { throw "Configuration file cannot be used: $Name must be true or false." }
  Set-Variable -Name $Name -Scope Script -Value $flag
}

function Normalize-Message {
  [CmdletBinding()]
  param([AllowNull()][string]$Message)

  if ($null -eq $Message) { return '' }
  $m = ($Message -replace "(`r`n|`n|`r)", ' ')
  $m = ($m -replace '\s{2,}', ' ').Trim()
  return $m
}

function Get-EventDedupeKey {
  [CmdletBinding()]
  param([Parameter(Mandatory=$true)]$Event)

  if ($null -ne $Event.RecordId) { return ("{0}|{1}" -f $Event.LogName, $Event.RecordId) }

  $tc = $Event.TimeCreated
  $msg = Normalize-Message -Message ([string]$Event.Message)
  return ("{0}|{1:o}|{2}|{3}|{4}" -f $Event.LogName, $tc, $Event.Id, $Event.ProviderName, $msg)
}

function Get-CollapseKey {
  [CmdletBinding()]
  param([Parameter(Mandatory=$true)]$Event)

  $sep = [char]0x1F
  $msg = if ($script:NormalizeMessage) { $Event.NormalizedMessage } else { Normalize-Message -Message ([string]$Event.Message) }
  return ("{0}{4}{1}{4}{2}{4}{3}" -f $Event.ProviderName, $Event.Id, $Event.LevelDisplayName, $msg, $sep)
}

function Invoke-Capability26MainPhase02 {
  param([hashtable]$RunState)
  $startTime = (Get-Date).AddHours(-$HoursBack)

  # -------------------------
  # Query
  # -------------------------
  $filter = @{
    LogName   = $LogName
    StartTime = $startTime
    Level     = $Level
  }
  if ($ProviderName -and $ProviderName.Count -gt 0) { $filter.ProviderName = $ProviderName }
  if ($Id -and $Id.Count -gt 0)                     { $filter.ID          = $Id }

  $RunState.eventsRaw = @()
}

function Invoke-Capability26MainPhase03 {
  param([hashtable]$RunState)
  $RunState.queryError = $null
  try {
    $RunState.eventsRaw = @(Get-WinEvent -FilterHashtable $filter -MaxEvents $MaxEvents -ErrorAction Stop)
  }
  catch {
    # A quiet log raises an error too; only the ID tells it apart, the text is localized.
    if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') {
      $RunState.queryError = $_.Exception.Message
      Write-Warning "Get-WinEvent query failed: $($RunState.queryError)"
    }
  }
}

function Invoke-Capability26MainPhase04 {
  param([hashtable]$RunState)
  $RunState.events = @(foreach ($e in $RunState.eventsRaw) {
    $msg = $null
    try { $msg = $e.Message } catch { $msg = $null }

    $norm = if ($NormalizeMessage) { Normalize-Message -Message ([string]$msg) } else { $null }

    [pscustomobject]@{
      TimeCreated       = $e.TimeCreated
      LevelDisplayName  = $e.LevelDisplayName
      Id                = $e.Id
      ProviderName      = $e.ProviderName
      LogName           = $LogName
      RecordId          = $e.RecordId
      Message           = $msg
      NormalizedMessage = $norm
    }
  })

  $RunState.dedupRemoved = 0
}

function Invoke-Capability26MainPhase05 {
  param([hashtable]$RunState)
  if ($Deduplicate -and $RunState.events.Count -gt 1) {
    $seen = New-Object 'System.Collections.Generic.HashSet[string]'
    $tmp = New-Object 'System.Collections.Generic.List[object]'
    foreach ($ev in $RunState.events) {
      $k = Get-EventDedupeKey -Event $ev
      if ($seen.Add($k)) { [void]$tmp.Add($ev) }
    }
    $RunState.dedupRemoved = ($RunState.events.Count - $tmp.Count)
    $RunState.events = $tmp.ToArray()
  }

  $RunState.exported = $false
  $RunState.exportError = $null
}

function Invoke-Capability26MainPhase06 {
  param([hashtable]$RunState)
  # A query that failed has nothing to export; an empty file would read as "no events".
  if ($ExportPath -and -not $RunState.queryError) {
    try {
      if ($NormalizeMessage) {
        Save-Csv -InputObject @($RunState.events |
          Select-Object TimeCreated, LevelDisplayName, Id, ProviderName, LogName, RecordId, NormalizedMessage) -Path $ExportPath
      } else {
        Save-Csv -InputObject @($RunState.events |
          Select-Object TimeCreated, LevelDisplayName, Id, ProviderName, LogName, RecordId, Message) -Path $ExportPath
      }

      $RunState.exported = $true
    }
    catch {
      $RunState.exportError = $_.Exception.Message
      Write-Warning ("CSV export failed for '{0}'. Error: {1}" -f $ExportPath, $RunState.exportError)
    }
  }

  # -------------------------
  # Summary (console only)
  # -------------------------
  $RunState.minTime = $null
  $RunState.maxTime = $null
  $RunState.levelStats = @()
  $RunState.providerStats = @()
  $RunState.idStats = @()
  $RunState.collapseSummary = @()
}

function Invoke-Capability26MainPhase07 {
  param([hashtable]$RunState)
  if ($RunState.events.Count -gt 0) {
    $RunState.minTime = ($RunState.events | Measure-Object -Property TimeCreated -Minimum).Minimum
    $RunState.maxTime = ($RunState.events | Measure-Object -Property TimeCreated -Maximum).Maximum

    $RunState.levelStats = @($RunState.events | Group-Object -Property LevelDisplayName | Sort-Object Count -Descending)
    $RunState.providerStats = @($RunState.events | Group-Object -Property ProviderName | Sort-Object Count -Descending | Select-Object -First 5)
    $RunState.idStats = @($RunState.events | Group-Object -Property Id | Sort-Object Count -Descending | Select-Object -First 5)

    if ($Collapse) {
      $RunState.collapseSummary = @(
        $RunState.events |
        Group-Object -Property { Get-CollapseKey -Event $_ } |
        Sort-Object Count -Descending |
        Select-Object -First $CollapseTop |
        ForEach-Object {
          $sample = $_.Group[0]
          $times = $_.Group | Select-Object -ExpandProperty TimeCreated
          [pscustomobject]@{
            Count     = $_.Count
            Provider  = $sample.ProviderName
            Id        = $sample.Id
            Level     = $sample.LevelDisplayName
            FirstSeen = ($times | Measure-Object -Minimum).Minimum
            LastSeen  = ($times | Measure-Object -Maximum).Maximum
          }
        }
      )
    }
  }
}

function Invoke-Capability26MainPhase08Step01 {
  param([hashtable]$RunState)
Write-Section "Eventlog Triage Summary"

    Write-UiLine ("LogName      : {0}" -f $LogName) -ForegroundColor White
    Write-UiLine ("HoursBack    : {0}" -f $HoursBack) -ForegroundColor White
    Write-UiLine ("StartTime    : {0}" -f $startTime) -ForegroundColor White
    Write-UiLine ("Level(s)     : {0}" -f ($Level -join ', ')) -ForegroundColor White
    Write-UiLine ("ProviderName : {0}" -f ($(if ($ProviderName -and $ProviderName.Count -gt 0) { $ProviderName -join ', ' } else { '<none>' }))) -ForegroundColor White
    Write-UiLine ("Id(s)        : {0}" -f ($(if ($Id -and $Id.Count -gt 0) { $Id -join ', ' } else { '<none>' }))) -ForegroundColor White
    Write-UiLine ("MaxEvents    : {0}" -f $MaxEvents) -ForegroundColor White
    Write-UiLine ("Returned     : {0}" -f $RunState.events.Count) -ForegroundColor White

    if ($RunState.events.Count -gt 0) {
      Write-UiLine ("TimeRange    : {0} .. {1}" -f $RunState.minTime, $RunState.maxTime) -ForegroundColor White
    } else {
      Write-UiLine ("TimeRange    : <n/a>") -ForegroundColor DarkGray
    }

    Write-UiLine ("Deduplicate  : {0} (removed: {1})" -f $Deduplicate, $RunState.dedupRemoved) -ForegroundColor DarkGray
    Write-UiLine ("Collapse     : {0} (top: {1})" -f $Collapse, $CollapseTop) -ForegroundColor DarkGray
}

function Invoke-Capability26MainPhase08Step02 {
  param([hashtable]$RunState)
Write-UiLine ("ExportPath   : {0}" -f ($(if ($ExportPath) { $ExportPath } else { '<none>' }))) -ForegroundColor DarkGray
    Write-UiLine ("Exported     : {0}" -f $RunState.exported) -ForegroundColor DarkGray

    Write-Info ""  # blank line (safe now)

    if ($RunState.levelStats.Count -gt 0) {
      Write-UiLine "Levels:" -ForegroundColor Cyan
      foreach ($g in $RunState.levelStats) {
        $c = Get-LevelColor -LevelDisplayName $g.Name
        Write-UiLine ("  {0,-12} {1,6}" -f $g.Name, $g.Count) -ForegroundColor $c
      }
    }

    if ($RunState.providerStats.Count -gt 0) {
      Write-Info ""
      Write-UiLine "Top Providers:" -ForegroundColor Cyan
      foreach ($g in $RunState.providerStats) {
        Write-UiLine ("  {0,-40} {1,6}" -f $g.Name, $g.Count) -ForegroundColor Gray
      }
    }
}

function Invoke-Capability26MainPhase08Step03 {
  param([hashtable]$RunState)
if ($RunState.idStats.Count -gt 0) {
      Write-Info ""
      Write-UiLine "Top Event IDs:" -ForegroundColor Cyan
      foreach ($g in $RunState.idStats) {
        Write-UiLine ("  {0,-10} {1,6}" -f $g.Name, $g.Count) -ForegroundColor Gray
      }
    }

    if ($RunState.collapseSummary.Count -gt 0) {
      Write-Info ""
      Write-UiLine "Top Similar (collapsed):" -ForegroundColor Cyan
      foreach ($row in $RunState.collapseSummary) {
        $c = Get-LevelColor -LevelDisplayName $row.Level
        Write-UiLine ("  {0,6}x  {1}/{2}/{3}   {4} .. {5}" -f $row.Count, $row.Provider, $row.Id, $row.Level, $row.FirstSeen, $row.LastSeen) -ForegroundColor $c
      }
    }

    Write-UiLine ('-' * 70) -ForegroundColor DarkGray
}

function Invoke-Capability26MainPhase08 {
  param([hashtable]$RunState)
  if (-not $Quiet) {
    . Invoke-Capability26MainPhase08Step01 -RunState $RunState
. Invoke-Capability26MainPhase08Step02 -RunState $RunState
. Invoke-Capability26MainPhase08Step03 -RunState $RunState
  }
}

function Invoke-Capability26MainPhase09 {
  param([hashtable]$RunState)
  $exportRequested = -not [string]::IsNullOrWhiteSpace($ExportPath)
  if ($RunState.queryError) {
    $findings += [pscustomobject]@{ Code = 'EVT-QueryFailed'; Severity = 'High'; Message = "Events of $LogName could not be checked: $($RunState.queryError)" }
  } elseif ($exportRequested -and -not $RunState.exported) {
    $findings += [pscustomobject]@{
      Code     = 'EVT-ExportFailed'
      Severity = 'Medium'
      Message  = ("Requested CSV export failed for '{0}': {1}" -f $ExportPath, $RunState.exportError)
    }
  }
}

function Invoke-Capability26Main {
  param([hashtable]$RunState)
  . Invoke-Capability26MainPhase02 -RunState $RunState
  . Invoke-Capability26MainPhase03 -RunState $RunState
  . Invoke-Capability26MainPhase04 -RunState $RunState
  . Invoke-Capability26MainPhase05 -RunState $RunState
  . Invoke-Capability26MainPhase06 -RunState $RunState
  . Invoke-Capability26MainPhase07 -RunState $RunState
  . Invoke-Capability26MainPhase08 -RunState $RunState
  . Invoke-Capability26MainPhase09 -RunState $RunState
}

function Get-Capability26ResultToken {
  param([hashtable]$RunState)
  $resultToken = if ($RunState.queryError) { 'FAIL' } elseif ($findings.Count -gt 0) { 'WARN' } else { 'OK' }
  if ($Strict -and $resultToken -eq 'WARN') { $resultToken = 'FAIL' }
  $RunState.summary = [pscustomobject]@{
    ComputerName    = $env:COMPUTERNAME
    Timestamp       = Get-Date
    EventsReturned  = @($RunState.events).Count
    ExportRequested = $exportRequested
    ExportPath      = $(if ($exportRequested) { $ExportPath } else { $null })
    Exported        = $RunState.exported
    ExportError     = $RunState.exportError
  }
  return $resultToken
}

# Runs the triage and leaves findings, token and summary in RunState; a failure is a result, not a crash.
function Invoke-Capability26Run {
  param([hashtable]$RunState)

  $findings = @()
  if ($Mode -eq 'Remediate') {
    $findings += [pscustomobject]@{ Code = 'EVT-ModeDowngradeToAudit'; Severity = 'Warning'; Message = 'Remediate mode is not supported by this script; running in audit behavior.' }
  }
  try {
    Import-TriageConfig -Path $ConfigPath -BoundParameters $EntryBoundParameters
    . Invoke-Capability26Main -RunState $RunState
    $RunState.resultToken = Get-Capability26ResultToken -RunState $RunState
  } catch {
    $findings += [pscustomobject]@{ Code = 'EVT-RunFailed'; Severity = 'High'; Message = "Event triage failed: $($_.Exception.Message)" }
    $RunState.resultToken = 'FAIL'
    $RunState.summary = [pscustomobject]@{ ComputerName = $env:COMPUTERNAME; Error = $_.Exception.Message }
  }
  $RunState.findings = $findings
}
