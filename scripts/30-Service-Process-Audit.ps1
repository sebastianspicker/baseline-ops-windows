#requires -version 5.1
<#
.SYNOPSIS
Audits running processes and services (Top CPU/RAM, service->process mapping, start mode, image path).

.DESCRIPTION
Best-practice output model (Windows PowerShell 5.1):
- Pipeline: one structured object only (easy for ConvertTo-Json, Export-Csv, Where-Object).
- Console: all formatting uses Write-UiLine / Write-Information and does not write to the pipeline.
- Optional JSON config. A file that is given but cannot be used (missing, empty, invalid, wrong type) gives FAIL.
- A failed process or service query gives FAIL.
- This script only audits. -Mode Remediate changes nothing and adds the finding SVC-ModeDowngradeToAudit.

.PARAMETER TopN
Number of processes to include in Top CPU (CPU seconds) and Top RAM (WorkingSet).

.PARAMETER ExportPath
Optional. Base path for CSV export (suffixes are appended).

.PARAMETER ConfigJsonPath
Optional. Path to a JSON config file. -ConfigPath means the same file; naming two different files gives FAIL.

.PARAMETER NoConsole
Suppress all console output (only pipeline object is emitted).

.PARAMETER NoColor
Disable colored console output (useful for non-interactive hosts).


.PARAMETER Mode
  'Audit' or 'Remediate'. This script only audits.

.PARAMETER ConfigPath
  Same as -ConfigJsonPath.

.PARAMETER OutputFormat
  Output format: Console, Json, Csv, or None.

.PARAMETER OutputPath
  File path for Json/Csv output.

.PARAMETER PassThru
  Emit structured v2 result object to pipeline.

.PARAMETER Strict
  Treat warnings as failures.

.PARAMETER Quiet
  Suppress console output.

.OUTPUTS
ProcessServiceAudit.Record (pscustomobject) with Summary, TopCpu, TopRam, Services, Config.
.EXAMPLE
  .\30-Service-Process-Audit.ps1

#>


[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
  [ValidateRange(1, 1000)]
  [int]$TopN = 20,

  [string]$ExportPath,

  [string]$ConfigJsonPath,

  [switch]$NoConsole,

  [switch]$NoColor

,
  [ValidateSet('Audit','Remediate')][string]$Mode = 'Audit',
  [string]$ConfigPath,
  [ValidateSet('Console','Json','Csv','None')][string]$OutputFormat = 'Console',
  [string]$OutputPath,
  [switch]$PassThru,
  [switch]$Strict,
  [switch]$Quiet
)

. (Join-Path $PSScriptRoot '_lib/Bootstrap.ps1')
function Initialize-Capability30Runtime {
  param($EntryBoundParameters)
  $RunState = @{

  }
Import-Module (Join-Path $script:LibPath 'Output.psm1') -Force
Import-Module (Join-Path $script:LibPath 'Common.psm1') -Force -DisableNameChecking
Import-Module (Join-Path $script:LibPath 'Results.psm1') -Force
Import-Module (Join-Path $script:LibPath 'JsonCatalog.psm1') -Force
Import-Module (Join-Path $script:LibPath Serialization.psm1) -Force


Set-StrictMode -Version Latest
$script:__V2Context = Initialize-V2Context -ScriptName '30-Service-Process-Audit.ps1' -BoundParameters $EntryBoundParameters `
  -Values @{ Mode = $Mode; ConfigPath = $ConfigPath; OutputFormat = $OutputFormat; OutputPath = $OutputPath; PassThru = $PassThru; Strict = $Strict; Quiet = $Quiet; NoColor = $NoColor; DeriveRemediate = $false }
if ($script:__V2Context.Quiet) { $InformationPreference = 'SilentlyContinue'; $VerbosePreference = 'SilentlyContinue' }
$script:NoColor = [bool]$script:__V2Context.NoColor
$ErrorActionPreference = 'Stop'

$RunState.isWindowsHost = ($env:OS -eq 'Windows_NT')
  $script:RunState = $RunState
}

. Initialize-Capability30Runtime -EntryBoundParameters $PSBoundParameters
if (-not $RunState.isWindowsHost) {
  $summary = [pscustomobject]@{
    ComputerName = $env:COMPUTERNAME
    Timestamp    = Get-Date
    Mode         = $Mode
    Supported    = $false
    Notes        = @('Skipped: this script is only supported on Windows hosts.')
  }
  $unsupportedResult = if ($Strict) { 'FAIL' } else { 'WARN' }
  $result = Get-V2ResultObject -ScriptName '30-Service-Process-Audit.ps1' -Mode $Mode -Result $unsupportedResult -Findings @() -Summary $summary -Metadata @{ UnsupportedHost = $true }
  Write-ResultObject -ResultObject $result -OutputFormat $OutputFormat -OutputPath $OutputPath
  if ($PassThru) { $result }
  exit (Get-V2ExitCode -Result $unsupportedResult)
}

# -----------------------------
# Console helpers (no pipeline)
# -----------------------------
function Test-InteractiveHost {
  [CmdletBinding()]
  param()

  try { return ($Host -and $Host.UI -and $Host.UI.RawUI) }
  catch { return $false }
}

function Initialize-ServiceProcessConsoleState {
  param()
$script:IsInteractive = Test-InteractiveHost
$script:UseColor = (-not $NoColor) -and $script:IsInteractive
}
. Initialize-ServiceProcessConsoleState




function Format-Bytes {
  [CmdletBinding()]
  param([Nullable[double]]$Bytes)

  if ($null -eq $Bytes) { return $null }

  $b = [double]$Bytes
  if ($b -ge 1TB) { return ("{0:N2} TB" -f ($b / 1TB)) }
  if ($b -ge 1GB) { return ("{0:N2} GB" -f ($b / 1GB)) }
  if ($b -ge 1MB) { return ("{0:N2} MB" -f ($b / 1MB)) }
  if ($b -ge 1KB) { return ("{0:N2} KB" -f ($b / 1KB)) }
  return ("{0:N0} B" -f $b)
}

# -----------------------------
# Config (defaults + JSON merge)
# -----------------------------
# Throws when a value in the file has the wrong type or is out of range.
function Set-ServiceProcessConfiguration {
  param([Parameter(Mandatory)][System.Collections.IDictionary]$Config, [Parameter(Mandatory)]$Json)

  foreach ($name in 'ExportEnabled', 'ShowListsInConsole', 'ShowServicesInConsole', 'ShowTopCpuInConsole', 'ShowTopRamInConsole') {
    $value = Get-OptionalProperty -Object $Json -Name $name
    if ($null -eq $value) { continue }
    if ($value -isnot [bool]) { throw "$name in the configuration file must be true or false." }
    $Config[$name] = $value
  }
  Set-ServiceProcessLimit -Config $Config -Json $Json
}

function Set-ServiceProcessLimit {
  param([Parameter(Mandatory)][System.Collections.IDictionary]$Config, [Parameter(Mandatory)]$Json)

  foreach ($limit in @(@('TopN', 1000), @('ConsoleMaxServices', 5000))) {
    $value = Get-OptionalProperty -Object $Json -Name $limit[0]
    if ($null -eq $value) { continue }
    $isNumber = $value -is [int] -or $value -is [long]
    if (-not $isNumber -or $value -lt 1 -or $value -gt $limit[1]) { throw "$($limit[0]) in the configuration file must be a whole number from 1 to $($limit[1])." }
    $Config[$limit[0]] = [int]$value
  }
}

# Reads -ConfigJsonPath (or -ConfigPath) into $Config and records a finding when the file cannot be used.
function Import-ServiceProcessConfiguration {
  param(
    [Parameter(Mandatory)][System.Collections.IDictionary]$Config,
    [AllowNull()][AllowEmptyString()][string]$Path,
    [AllowNull()][AllowEmptyString()][string]$CommonPath,
    [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[object]]$Findings
  )

  $state = [pscustomobject]@{ Path = $(if ($Path) { $Path } else { $CommonPath }); Loaded = $false; Status = 'NotProvided'; Error = $null }
  if (-not $state.Path) { return $state }
  try {
    if ($Path -and $CommonPath -and $Path -ne $CommonPath) { throw '-ConfigJsonPath and -ConfigPath name different files.' }
    $state.Status = (Read-JsonFileWithStatus -Path $state.Path).Meta.Status
    Set-ServiceProcessConfiguration -Config $Config -Json (Read-RequiredJsonFile -Path $state.Path)
    $state.Loaded = $true
  } catch {
    $state.Error = $_.Exception.Message
    Add-Finding -FindingList $Findings -Code 'CFG-ConfigLoadFailed' -Severity 'High' -Message $state.Error -Extra @{ Path = $state.Path; Status = $state.Status }
  }
  return $state
}

# -----------------------------
# Data collection
# -----------------------------
function Get-SafeProcessSnapshot {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)]
    [System.Diagnostics.Process]$Process
  )

  $startTime = $null
  try { $startTime = $Process.StartTime } catch {
    Write-Verbose ("Process StartTime read failed for PID {0}: {1}" -f $Process.Id,$_.Exception.Message)
  }

  $path = $null
  try { $path = $Process.Path } catch {
    Write-Verbose ("Process path read failed for PID {0}: {1}" -f $Process.Id,$_.Exception.Message)
  }

  [pscustomobject]@{
    Name         = $Process.Name
    Id           = $Process.Id
    CPU          = $Process.CPU          # CPU is cumulative seconds, not %.
    WorkingSet64 = $Process.WorkingSet64
    StartTime    = $startTime
    Path         = $path
  }
}

function Resolve-ExportTarget {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)]
    [string]$ExportPath
  )

  $folder = Split-Path -Path $ExportPath -Parent
  if ([string]::IsNullOrWhiteSpace($folder)) { $folder = (Get-Location).Path }

  if (-not (Test-Path -LiteralPath $folder)) {
    New-Item -Path $folder -ItemType Directory -Force | Out-Null
  }

  $base = [IO.Path]::GetFileNameWithoutExtension($ExportPath)

  [pscustomobject]@{
    Folder = $folder
    Base   = $base
  }
}

# A failed query is a finding, never an empty list that looks like a quiet machine.
function Add-ServiceQueryFailure {
  param([Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][string]$Reason, [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[object]]$Findings)

  Add-Finding -FindingList $Findings -Code 'SVC-QueryFailed' -Severity 'High' -Message ("{0} could not be checked: {1}" -f $Name, $Reason)
}

function Get-ProcessSource {
  param([Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[object]]$Findings)

  try {
    foreach ($p in (Get-Process -ErrorAction Stop)) { Get-SafeProcessSnapshot -Process $p }
  } catch {
    Add-ServiceQueryFailure -Name 'The process list' -Reason $_.Exception.Message -Findings $Findings
  }
}

# Services via CIM (Win32_Service provides StartMode/StartName/PathName/ProcessId).
function Get-ServiceSource {
  param([Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[object]]$Findings)

  try {
    Get-CimInstance -ClassName Win32_Service -ErrorAction Stop | Select-Object Name, DisplayName, State, StartMode, StartName, ProcessId, PathName
  } catch {
    Add-ServiceQueryFailure -Name 'The service list' -Reason $_.Exception.Message -Findings $Findings
  }
}

function Get-ServiceRow {
  param([Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Service, [Parameter(Mandatory)][hashtable]$ProcessPath)

  foreach ($s in $Service) {
    # Win32_Service reports UInt32, the process list Int32.
    $id = [int]$s.ProcessId
    [pscustomobject]@{
      Name        = $s.Name
      DisplayName = $s.DisplayName
      State       = $s.State
      StartMode   = $s.StartMode
      StartName   = $s.StartName
      ProcessId   = $s.ProcessId
      PathName    = $s.PathName
      ProcessPath = if ($id -gt 0 -and $ProcessPath.ContainsKey($id)) { $ProcessPath[$id] } else { $null }
    }
  }
}

function Export-ServiceProcessReport {
  param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][System.Collections.IDictionary]$Table)

  $target = Resolve-ExportTarget -ExportPath $Path
  foreach ($suffix in $Table.Keys) {
    Save-Csv -InputObject @($Table[$suffix]) -Path (Join-Path $target.Folder ($target.Base + "_$suffix.csv"))
  }
  Write-ConsoleInfo ("CSV export written to: {0}\{1}_*.csv" -f $target.Folder, $target.Base)
}

# Join map: PID -> process image path (if accessible)
function Get-ProcessPathMap {
  param([Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Process)

  $map = @{}
  foreach ($p in $Process) {
    if (-not $map.ContainsKey([int]$p.Id)) { $map[[int]$p.Id] = $p.Path }
  }
  return $map
}

function Get-ServiceProcessSummary {
  param(
    [Parameter(Mandatory)][System.Collections.IDictionary]$Config,
    [Parameter(Mandatory)]$ConfigState,
    [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Process,
    [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Service,
    [AllowNull()][AllowEmptyString()][string]$ExportPath
  )

  $hasExportPath = -not [string]::IsNullOrWhiteSpace($ExportPath)
  [pscustomobject]@{
    ComputerName     = $env:COMPUTERNAME
    Timestamp        = Get-Date
    TopN             = [int]$Config.TopN
    ProcessCount     = $Process.Count
    ServiceCount     = $Service.Count
    RunningServices  = @($Service | Where-Object { $_.State -eq 'Running' }).Count
    ConfigJsonPath   = if ($ConfigState.Path) { $ConfigState.Path } else { $null }
    ConfigPathProvided = [bool]$ConfigState.Path
    ConfigLoaded     = $ConfigState.Loaded
    ConfigLoadStatus = $ConfigState.Status
    ConfigLoadError  = $ConfigState.Error
    ExportEnabled    = [bool]($Config.ExportEnabled -and $hasExportPath)
    ExportBasePath   = if ($hasExportPath) { $ExportPath } else { $null }
  }
}

function Invoke-Capability30MainPhase04Step01 {
Write-UiLine ""

    Write-UiRule -Title "Process/Service Audit"
    Write-ConsoleLine -Message ("Computer : {0}" -f $summary.ComputerName) -Style Header
    Write-ConsoleLine -Message ("Time     : {0}" -f $summary.Timestamp) -Style Dim

    Write-UiLine ""
    Write-UiRule -Title "Counts"
    Write-ConsoleLine -Message ("Processes        : {0}" -f $summary.ProcessCount) -Style Default

    $svcLine = "Services         : {0} (Running: {1})" -f $summary.ServiceCount, $summary.RunningServices
    if ($summary.RunningServices -gt 0) { Write-ConsoleLine -Message $svcLine -Style Ok } else { Write-ConsoleLine -Message $svcLine -Style Warn }

    Write-ConsoleLine -Message ("TopN             : {0}" -f $summary.TopN) -Style Default

    Write-UiLine ""
    Write-UiRule -Title "Config"
    if ($summary.ConfigLoaded) {
      Write-ConsoleLine -Message "Config loaded    : True" -Style Ok
    } elseif ($summary.ConfigPathProvided) {
      Write-ConsoleLine -Message ("Config loaded    : False ({0}; defaults in use)" -f $summary.ConfigLoadStatus) -Style Warn
    } else {
      Write-ConsoleLine -Message "Config loaded    : False (defaults in use)" -Style Warn
    }

    if ($summary.ConfigJsonPath) {
      Write-ConsoleLine -Message ("Config JSON path : {0}" -f $summary.ConfigJsonPath) -Style Dim
    }

    if (@($findings | Where-Object { $_.Code -eq 'EXPORT-Failed' }).Count -gt 0) {
      Write-ConsoleLine -Message "CSV export       : Failed (see the finding EXPORT-Failed)" -Style Warn
    } elseif ($summary.ExportEnabled) {
      Write-ConsoleLine -Message "CSV export       : Enabled" -Style Ok
    } else {
      Write-ConsoleLine -Message "CSV export       : Disabled" -Style Dim
    }
}

function Invoke-Capability30MainPhase04Step02Stage01 {
  param([hashtable]$RunState)
if ($Config.ShowTopCpuInConsole) {
        Write-UiLine ""
        Write-UiRule -Title ("Top CPU (CPU seconds, cumulative) - Top {0}" -f $RunState.effectiveTopN)
        $RunState.topCpu |
          Select-Object Name, Id, CPU, WorkingSet64, StartTime, Path |
          ForEach-Object {
            $ws = Format-Bytes $_.WorkingSet64
            Write-ConsoleLine -Message ("{0,-28} {1,6}  CPU(s): {2,10:N2}  WS: {3,10}  Start: {4}" -f $_.Name, $_.Id, $_.CPU, $ws, $_.StartTime) -Style Default
          }
      }

      if ($Config.ShowTopRamInConsole) {
        Write-UiLine ""
        Write-UiRule -Title ("Top RAM (WorkingSet) - Top {0}" -f $RunState.effectiveTopN)
        $RunState.topRam |
          Select-Object Name, Id, CPU, WorkingSet64, StartTime, Path |
          ForEach-Object {
            $ws = Format-Bytes $_.WorkingSet64
            Write-ConsoleLine -Message ("{0,-28} {1,6}  WS: {2,10}  CPU(s): {3,10:N2}  Start: {4}" -f $_.Name, $_.Id, $ws, $_.CPU, $_.StartTime) -Style Default
          }
      }
}

function Invoke-Capability30MainPhase04Step02Stage02 {
if ($Config.ShowServicesInConsole) {
        Write-UiLine ""
        Write-UiRule -Title ("Services (sample) - showing up to {0}" -f $Config.ConsoleMaxServices)

        $svcSample = $svcEnriched | Select-Object -First $Config.ConsoleMaxServices
        foreach ($s in $svcSample) {
          $stateStyle = if ($s.State -eq 'Running') { 'Ok' } else { 'Dim' }
          Write-ConsoleLine -Message ("[{0}] {1} ({2})  StartMode={3}  Account={4}" -f $s.State, $s.Name, $s.DisplayName, $s.StartMode, $s.StartName) -Style $stateStyle
        }

        if ($svcEnriched.Count -gt $Config.ConsoleMaxServices) {
          Write-ConsoleLine -Message ("... truncated: {0} more services not shown (pipeline output still contains all)." -f ($svcEnriched.Count - $Config.ConsoleMaxServices)) -Style Warn
        }
      }
}

function Invoke-Capability30MainPhase04Step02 {
  param([hashtable]$RunState)
if ($Config.ShowListsInConsole) {
      . Invoke-Capability30MainPhase04Step02Stage01 -RunState $RunState
. Invoke-Capability30MainPhase04Step02Stage02
    }
}

function Invoke-Capability30MainPhase04Step03 {
Write-UiLine ""
    Write-UiRule -Title "End"
}

function Invoke-Capability30MainPhase04 {
  param([hashtable]$RunState)
  if (-not $NoConsole -and -not $Quiet) {
    . Invoke-Capability30MainPhase04Step01
. Invoke-Capability30MainPhase04Step02 -RunState $RunState
. Invoke-Capability30MainPhase04Step03
  }
}
function Get-ServiceProcessDefaultConfig {
  param([Parameter(Mandatory)][int]$TopN, [Parameter(Mandatory)][bool]$ExportEnabled)

  [ordered]@{
    TopN                  = $TopN
    ExportEnabled         = $ExportEnabled
    ShowListsInConsole    = $true
    ShowServicesInConsole = $true
    ShowTopCpuInConsole   = $true
    ShowTopRamInConsole   = $true
    ConsoleMaxServices    = 60      # prevent a wall of text by default
  }
}

function Invoke-ServiceProcessAudit {
  param(
    [Parameter(Mandatory)][System.Collections.IDictionary]$Config,
    [Parameter(Mandatory)][System.Collections.IDictionary]$Bound,
    [Parameter(Mandatory)][string]$Mode,
    [Parameter(Mandatory)][hashtable]$RunState,
    [switch]$Strict
  )

  $findings = Get-FindingsList
  if ($Mode -eq 'Remediate') {
    Add-Finding -FindingList $findings -Code 'SVC-ModeDowngradeToAudit' -Severity 'Medium' -Message 'Remediate mode is not supported by this script; nothing was changed.'
  }
  $configState = Import-ServiceProcessConfiguration -Config $Config -Path $Bound['ConfigJsonPath'] -CommonPath $Bound['ConfigPath'] -Findings $findings
  if ($Bound.ContainsKey('TopN')) { $Config.TopN = [int]$Bound['TopN'] }
  $RunState.effectiveTopN = [int]$Config.TopN

  $procs = @(Get-ProcessSource -Findings $findings)
  $services = @(Get-ServiceSource -Findings $findings)
  $RunState.queryFailed = @($findings | Where-Object { $_.Code -eq 'SVC-QueryFailed' }).Count -gt 0
  $RunState.topCpu = @($procs | Sort-Object CPU -Descending | Select-Object -First $RunState.effectiveTopN)
  $RunState.topRam = @($procs | Sort-Object WorkingSet64 -Descending | Select-Object -First $RunState.effectiveTopN)
  $svcEnriched = @(Get-ServiceRow -Service $services -ProcessPath (Get-ProcessPathMap -Process $procs))

  $summary = Get-ServiceProcessSummary -Config $Config -ConfigState $configState -Process $procs -Service $svcEnriched -ExportPath $Bound['ExportPath']
  if ($summary.ExportEnabled) {
    Invoke-ReportExport -FindingList $findings -Export {
      Export-ServiceProcessReport -Path $Bound['ExportPath'] -Table ([ordered]@{ summary = $summary; topcpu = $RunState.topCpu; topram = $RunState.topRam; services = $svcEnriched })
    }
  }
  . Invoke-Capability30MainPhase04 -RunState $RunState

  # V2 output contract
  $resultToken = Get-OpenFindingResultToken -Findings $findings -Strict:$Strict -Failed:($RunState.queryFailed -or [bool]$configState.Error)
  return Get-V2ResultObject -ScriptName '30-Service-Process-Audit.ps1' -Mode $Mode -Result $resultToken -Findings (ConvertTo-ObjectArray -InputObject $findings) -Summary $summary -Metadata @{ TopCpu = $RunState.topCpu; TopRam = $RunState.topRam; Services = $svcEnriched; Config = [pscustomobject]$Config }
}

$config = Get-ServiceProcessDefaultConfig -TopN $TopN -ExportEnabled (-not [string]::IsNullOrWhiteSpace($ExportPath))
$v2Result = Invoke-ServiceProcessAudit -Config $config -Bound $PSBoundParameters -Mode $Mode -RunState $RunState -Strict:$Strict
Write-ResultObject -ResultObject $v2Result -OutputFormat $OutputFormat -OutputPath $OutputPath
if ($PassThru) { $v2Result }
$resultToken = $v2Result.Result
exit (Get-V2ExitCode -Result $resultToken)
