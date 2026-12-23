#requires -version 5.1
<#
.SYNOPSIS
Audit Windows Time Service (w32time): service state, time source, sync health indicators, and configuration.

.DESCRIPTION
Collects service status and w32tm outputs (/query /source, /status /verbose, /configuration), evaluates health indicators,
creates structured findings, and optionally exports CSV + raw TXT dumps.

Best-practice goals (PowerShell 5.1, 2025):
- Pipeline output: structured objects only (Export-Csv / ConvertTo-Json / Where-Object safe).
- Console output: all formatting via Write-UiLine / Write-Information only (no formatting objects on the pipeline).
- StrictMode-safe counting patterns (.Count pitfalls).

.PARAMETER ExportPath
Base path/filename for export. Example: C:\Temp\TimeHealth.csv -> _summary.csv/_findings.csv and _*.txt.

.PARAMETER AutoStartService
With -Mode Remediate, starts w32time if it is not running (may require admin rights). In Audit mode the
service is not started and a finding reports that.

.PARAMETER ConfigJsonPath
Optional JSON file path supplied with $ConfigJsonPath. Without a path the defaults apply. A file that is given
but cannot be used fails the run and nothing is checked or started.

.PARAMETER NoConsoleSummary
Suppresses the formatted console summary; pipeline output is still returned.


.PARAMETER Mode
  'Audit' reports only. 'Remediate' allows the service start that -AutoStartService requests; without that
  switch nothing is changed and a finding reports it.

.PARAMETER ConfigPath
  Same file as -ConfigJsonPath. Two different files fail the run.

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

.PARAMETER NoColor
  Disable colored output.

.OUTPUTS
One object: Summary, Findings, Raw, ConfigUsed, ConfigMeta.
.EXAMPLE
  .\34-TimeSync-Health.ps1

#>


[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
  [string]$ExportPath,
  [switch]$AutoStartService,
  [string]$ConfigJsonPath,
  [switch]$NoConsoleSummary,
  [ValidateSet('Audit','Remediate')][string]$Mode = 'Audit',
  [string]$ConfigPath,
  [ValidateSet('Console','Json','Csv','None')][string]$OutputFormat = 'Console',
  [string]$OutputPath,
  [switch]$PassThru, [switch]$Strict,
  [switch]$Quiet, [switch]$NoColor
)

. (Join-Path $PSScriptRoot '_lib/Bootstrap.ps1')
Import-Module (Join-Path $script:LibPath 'Output.psm1') -Force
Import-Module (Join-Path $script:LibPath 'Console.psm1') -Force
Import-Module (Join-Path $script:LibPath 'Common.psm1') -Force -DisableNameChecking
Import-Module (Join-Path $script:LibPath 'Registry.psm1') -Force -DisableNameChecking
Import-Module (Join-Path $script:LibPath 'Results.psm1') -Force
Import-Module (Join-Path $script:LibPath 'JsonCatalog.psm1') -Force
Import-Module (Join-Path $script:LibPath 'External.psm1') -Force -DisableNameChecking
Import-Module (Join-Path $script:LibPath 'Validation.psm1') -Force
Import-Module (Join-Path $script:LibPath 'Serialization.psm1') -Force

Set-StrictMode -Version Latest
$script:__V2Context = Initialize-V2Context -ScriptName '34-TimeSync-Health.ps1' -BoundParameters $PSBoundParameters `
  -Values @{ Mode = $Mode; ConfigPath = $ConfigPath; OutputFormat = $OutputFormat; OutputPath = $OutputPath; PassThru = $PassThru; Strict = $Strict; Quiet = $Quiet; NoColor = $NoColor; DeriveRemediate = $false }
if ($script:__V2Context.Quiet) { $InformationPreference = 'SilentlyContinue'; $VerbosePreference = 'SilentlyContinue' }
$script:NoColor = [bool]$script:__V2Context.NoColor
$ErrorActionPreference = 'Stop'

if ($env:OS -ne 'Windows_NT') {
  $summary = [pscustomobject]@{
    ComputerName = $env:COMPUTERNAME
    Timestamp    = Get-Date
    Mode         = $Mode
    Supported    = $false
    Notes        = @('Skipped: this script is only supported on Windows hosts.')
  }
  $unsupportedResult = if ($Strict) { 'FAIL' } else { 'WARN' }
  $result = Get-V2ResultObject -ScriptName '34-TimeSync-Health.ps1' -Mode $Mode -Result $unsupportedResult -Findings @() -Summary $summary -Metadata @{ UnsupportedHost = $true }
  Write-ResultObject -ResultObject $result -OutputFormat $OutputFormat -OutputPath $OutputPath
  if ($PassThru) { $result }
  exit (Get-V2ExitCode -Result $unsupportedResult)
}

# ----------------------------
# Configuration
# ----------------------------

function Get-DefaultConfig {
  [pscustomobject]@{
    Thresholds = [pscustomobject]@{
      RootDispersionSecondsWarn = 5.0
      PhaseOffsetSecondsWarn    = 1.0
    }
    Behavior = [pscustomobject]@{
      TreatW32tmFailureAsHighFinding     = $true
      AlwaysRunW32tmEvenIfServiceStopped = $false
    }
    Console = [pscustomobject]@{
      UseWriteInformation = $false
    }
  }
}

function Set-TimeSyncSetting {
  param($Setting, $Source)
  $value = Get-OptionalProperty -Object $Source -Name $Setting.Name
  if ($null -eq $value) { return }
  $valid = if ($Setting.Value -is [bool]) { $value -is [bool] } else { $value.GetType().Name -in 'Int32', 'Int64', 'Double', 'Decimal' }
  if (-not $valid) { throw "Configuration file cannot be used: $($Setting.Name) has the wrong type." }
  $Setting.Value = $value
}

function Merge-TimeSyncConfig {
  param($Defaults, $Config)
  foreach ($section in $Defaults.PSObject.Properties) {
    $source = Get-OptionalProperty -Object $Config -Name $section.Name
    if ($null -eq $source) { continue }
    if ($source -isnot [System.Management.Automation.PSCustomObject]) { throw "Configuration file cannot be used: $($section.Name) must be a JSON object." }
    foreach ($setting in $section.Value.PSObject.Properties) { Set-TimeSyncSetting -Setting $setting -Source $source }
  }
}

function Read-TimeSyncConfig {
  param([string]$JsonPath, [string]$CommonPath)
  if ($JsonPath -and $CommonPath -and $JsonPath -ne $CommonPath) { throw '-ConfigPath and -ConfigJsonPath name different files.' }
  $config = Get-DefaultConfig
  $path = if ($JsonPath) { $JsonPath } else { $CommonPath }
  $user = Read-RequiredJsonFile -Path $path
  $state = 'DefaultUsed'
  if ($null -ne $user) {
    Merge-TimeSyncConfig -Defaults $config -Config $user
    $state = 'Loaded'
  }
  [pscustomobject]@{ Config = $config; LoadState = $state }
}

function Get-TimeSyncConfigState {
  param($Findings, [string]$JsonPath, [string]$CommonPath)
  try {
    $read = Read-TimeSyncConfig -JsonPath $JsonPath -CommonPath $CommonPath
  } catch {
    Add-Finding -FindingList $Findings -Code 'CFG-Invalid' -Severity 'High' -Message ("Nothing was checked or changed. {0}" -f $_.Exception.Message)
    return [pscustomobject]@{ Config = $null; LoadState = 'Invalid'; LoadDetail = $_.Exception.Message }
  }
  $code = 'CFG-DefaultUsed'
  $detail = 'No JSON config path provided.'
  if ($read.LoadState -eq 'Loaded') { $code = 'CFG-Loaded'; $detail = 'JSON config loaded successfully from [configured path].' }
  Add-Finding -FindingList $Findings -Code $code -Severity 'Info' -Message $detail
  [pscustomobject]@{ Config = $read.Config; LoadState = $read.LoadState; LoadDetail = $detail }
}

# ----------------------------
# Service and registry
# ----------------------------

function Get-TimeService {
  param($Findings)
  try {
    return Get-Service -Name 'w32time' -ErrorAction Stop
  } catch {
    Add-Finding -FindingList $Findings -Code 'TIME-ServiceQueryFailed' -Severity 'High' -Message ("The w32time service could not be checked: {0}" -f $_.Exception.Message)
    return $null
  }
}

# A declined or simulated start reports nothing: the "not running" finding stays open.
function Start-TimeService {
  param($Findings, $Service, $NotRunning, [System.Management.Automation.PSCmdlet]$Cmdlet)
  if (-not $Cmdlet.ShouldProcess('w32time', 'Start service')) { return $Service }
  try {
    Start-Service -Name 'w32time' -ErrorAction Stop
    $current = Get-Service -Name 'w32time' -ErrorAction Stop
  } catch {
    Add-Finding -FindingList $Findings -Code 'TIME-ServiceStartException' -Severity 'High' -Message ("Start-Service w32time failed: {0}" -f $_.Exception.Message)
    return $Service
  }
  if ($current.Status -ne 'Running') {
    Add-Finding -FindingList $Findings -Code 'TIME-ServiceStartFailed' -Severity 'High' -Message ("Start-Service executed but service is still {0}." -f $current.Status)
    return $current
  }
  $NotRunning | Add-Member -NotePropertyName Resolved -NotePropertyValue $true -Force
  Add-Finding -FindingList $Findings -Code 'TIME-ServiceAutoStarted' -Severity 'Info' -Message ("w32time service was started (AutoStartService). Previous status: {0}." -f $Service.Status)
  return $current
}

function Add-TimeModeFindings {
  param($Findings, [bool]$Remediate, [bool]$StartRequested)
  if ($StartRequested -and -not $Remediate) {
    Add-Finding -FindingList $Findings -Code 'TIME-AutoStartSkipped' -Severity 'Medium' -Message '-AutoStartService needs -Mode Remediate; the service was not started.'
  }
  if ($Remediate -and -not $StartRequested) {
    Add-Finding -FindingList $Findings -Code 'TIME-ModeDowngradeToAudit' -Severity 'Medium' -Message 'Remediate mode only starts the service with -AutoStartService; running in audit behavior.'
  }
}

function Update-TimeService {
  param($Findings, [bool]$Remediate, [bool]$StartRequested, [System.Management.Automation.PSCmdlet]$Cmdlet)
  Add-TimeModeFindings -Findings $Findings -Remediate $Remediate -StartRequested $StartRequested
  $service = Get-TimeService -Findings $Findings
  if ($null -eq $service -or $service.Status -eq 'Running') { return $service }
  Add-Finding -FindingList $Findings -Code 'TIME-ServiceNotRunning' -Severity 'High' -Message ("w32time service is {0}." -f $service.Status)
  if (-not ($Remediate -and $StartRequested)) { return $service }
  $notRunning = $Findings[$Findings.Count - 1]
  return Start-TimeService -Findings $Findings -Service $service -NotRunning $notRunning -Cmdlet $Cmdlet
}

# A value from Group Policy wins over the one of the service.
function Get-TimeRegistryValue {
  param([Parameter(Mandatory)][string]$Key, [Parameter(Mandatory)][string]$Name)
  $value = Get-RegValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\W32Time\$Key" -Name $Name
  if ($null -ne $value) { return $value }
  return (Get-RegValue -Path "HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\$Key" -Name $Name)
}

function Get-TimeRegistryState {
  param($Findings)
  $state = [pscustomobject]@{
    Type             = Get-TimeRegistryValue -Key 'Parameters' -Name 'Type'
    NtpServer        = Get-TimeRegistryValue -Key 'Parameters' -Name 'NtpServer'
    NtpClientEnabled = Get-TimeRegistryValue -Key 'TimeProviders\NtpClient' -Name 'Enabled'
  }
  # Windows always has this value, so a missing one means the settings could not be read.
  if ($null -eq $state.Type) {
    Add-Finding -FindingList $Findings -Code 'TIME-RegistryUnreadable' -Severity 'Medium' -Message 'The W32Time registry settings could not be checked.'
  }
  return $state
}

function Test-TimeRegistryState {
  param($Findings, $State)
  if ($State.Type -eq 'NoSync') {
    Add-Finding -FindingList $Findings -Code 'TIME-TypeNoSync' -Severity 'High' -Message 'Registry Type=NoSync: time service will not synchronize.'
  }
  if ($State.Type -eq 'NTP' -and -not $State.NtpServer) {
    Add-Finding -FindingList $Findings -Code 'TIME-TypeNtpButNoServer' -Severity 'Medium' -Message 'Registry Type=NTP but NtpServer is empty/unreadable.'
  }
  if ($null -ne $State.NtpClientEnabled -and [int]$State.NtpClientEnabled -eq 0) {
    Add-Finding -FindingList $Findings -Code 'TIME-NtpClientDisabled' -Severity 'High' -Message 'NtpClient provider is disabled (TimeProviders\\NtpClient\\Enabled=0).'
  }
}

# ----------------------------
# w32tm evidence
# ----------------------------

function Get-NativeFailureReason {
  param($Native)
  if ($null -eq $Native) { return 'start failure' }
  if ($Native.TimedOut) { return 'timeout' }
  if ($Native.OutputTruncated -or $Native.StderrTruncated) { return 'truncated output' }
  if (-not $Native.Success) { return 'non-zero exit code' }
  return $null
}

function Invoke-W32tmQuery {
  param($Findings, [Parameter(Mandatory)][string[]]$Arguments, [string]$Severity)
  $native = Invoke-NativeCommand -Command 'w32tm.exe' -Arguments $Arguments -CaptureOutput -Quiet -TimeoutSeconds 30 -MaxOutputBytes 262144
  $text = if ($null -ne $native) { ([string]$native.Stdout).Trim() } else { '' }
  $reason = Get-NativeFailureReason -Native $native
  if (-not $reason) { return [pscustomobject]@{ Text = $text; Complete = $true } }
  $exitCode = if ($null -ne $native) { $native.ExitCode } else { -1 }
  Add-Finding -FindingList $Findings -Code 'TIME-W32tmCommandFailed' -Severity $Severity -Message ("w32tm evidence is incomplete: w32tm.exe {0} ({1}; ExitCode={2})." -f ($Arguments -join ' '), $reason, $exitCode) -Extra @{ Data = $text }
  return [pscustomobject]@{ Text = $text; Complete = $false }
}

# The labels are translated; the order of the lines and the numbers are not.
function Get-W32tmValue {
  param([string[]]$Lines, [int]$Position, [string]$Pattern)
  if ($Lines.Count -lt $Position) { return $null }
  $match = [regex]::Match($Lines[$Position - 1], $Pattern)
  if (-not $match.Success) { return $null }
  return [double]::Parse($match.Groups[1].Value.Replace(',', '.'), [Globalization.CultureInfo]::InvariantCulture)
}

function Get-W32tmStatusFields {
  param([string]$Text)
  $lines = @($Text -split '\r?\n' | Where-Object { $_.Trim() })
  $seconds = ':\s*([-+]?\d+(?:[.,]\d+)?)s\b'
  [pscustomobject]@{
    LeapIndicator  = Get-W32tmValue -Lines $lines -Position 1 -Pattern ':\s*([0-3])(?!\d)'
    RootDispersion = Get-W32tmValue -Lines $lines -Position 5 -Pattern $seconds
    PhaseOffset    = Get-W32tmValue -Lines $lines -Position 10 -Pattern $seconds
    LastSyncError  = Get-W32tmValue -Lines $lines -Position 15 -Pattern ':\s*(\d+)(?!\d)'
  }
}

function Test-W32tmOffsets {
  param($Findings, $Fields, $Thresholds)
  if ($null -ne $Fields.RootDispersion -and $Fields.RootDispersion -ge $Thresholds.RootDispersionSecondsWarn) {
    Add-Finding -FindingList $Findings -Code 'TIME-RootDispersionHigh' -Severity 'Medium' -Message ("Root Dispersion is high ({0}s >= {1}s)." -f $Fields.RootDispersion, $Thresholds.RootDispersionSecondsWarn)
  }
  if ($null -ne $Fields.PhaseOffset -and [math]::Abs($Fields.PhaseOffset) -ge $Thresholds.PhaseOffsetSecondsWarn) {
    Add-Finding -FindingList $Findings -Code 'TIME-PhaseOffsetHigh' -Severity 'Medium' -Message ("Phase Offset is high ({0}s >= {1}s)." -f [math]::Abs($Fields.PhaseOffset), $Thresholds.PhaseOffsetSecondsWarn)
  }
}

function Test-W32tmStatus {
  param($Findings, [string]$Text, $Thresholds)
  $fields = Get-W32tmStatusFields -Text $Text
  $missing = @($fields.PSObject.Properties | Where-Object { $null -eq $_.Value } | ForEach-Object { $_.Name })
  if ($missing.Count -gt 0) {
    Add-Finding -FindingList $Findings -Code 'TIME-StatusNotParsed' -Severity 'Medium' -Message ("w32tm status could not be checked, not found: {0}." -f ($missing -join ', '))
  }
  if ($fields.LeapIndicator -eq 3) {
    Add-Finding -FindingList $Findings -Code 'TIME-LeapUnsync' -Severity 'High' -Message 'Leap Indicator = 3 (not synchronized).'
  }
  if ($fields.LastSyncError) {
    Add-Finding -FindingList $Findings -Code 'TIME-LastSyncError' -Severity 'Medium' -Message ("Last Sync Error is non-zero: {0}" -f $fields.LastSyncError)
  }
  Test-W32tmOffsets -Findings $Findings -Fields $fields -Thresholds $Thresholds
}

function Test-W32tmSource {
  param($Findings, [string]$Source, [string]$Status)
  # 0x4C4F434C is the reference id "LOCL" of the local clock in every language.
  if ($Source -match 'Free-running System Clock|Local CMOS Clock' -or $Status -match '0x4C4F434C') {
    Add-Finding -FindingList $Findings -Code 'TIME-FreeRunning' -Severity 'High' -Message ("Time source is the local clock, no NTP/domain sync: {0}" -f $Source)
  }
}

function Get-W32tmEvidence {
  param($Findings, $Service, $Config)
  $evidence = [pscustomobject]@{ SourceText = $null; StatusVerboseText = $null; ConfigText = $null }
  if ($null -ne $Service -and $Service.Status -ne 'Running' -and -not $Config.Behavior.AlwaysRunW32tmEvenIfServiceStopped) {
    Add-Finding -FindingList $Findings -Code 'TIME-W32tmSkipped' -Severity 'Medium' -Message 'w32tm queries skipped because w32time is not running.'
    return $evidence
  }
  $severity = if ($Config.Behavior.TreatW32tmFailureAsHighFinding) { 'High' } else { 'Medium' }
  $source = Invoke-W32tmQuery -Findings $Findings -Arguments @('/query','/source') -Severity $severity
  $status = Invoke-W32tmQuery -Findings $Findings -Arguments @('/query','/status','/verbose') -Severity $severity
  $configuration = Invoke-W32tmQuery -Findings $Findings -Arguments @('/query','/configuration') -Severity $severity
  $evidence.SourceText = $source.Text
  $evidence.StatusVerboseText = $status.Text
  $evidence.ConfigText = $configuration.Text
  Test-W32tmSource -Findings $Findings -Source $source.Text -Status $status.Text
  if ($status.Complete) { Test-W32tmStatus -Findings $Findings -Text $status.Text -Thresholds $Config.Thresholds }
  return $evidence
}

# ----------------------------
# Output
# ----------------------------

function Export-TimeSyncText {
  param([string]$Path, [string]$Text)
  if (-not $Text) { return }
  if (-not (Initialize-SafeOutputFilePath -Path $Path)) { throw "Export path is not a safe local file: $Path" }
  [IO.File]::WriteAllText((Resolve-FileSystemProviderPath -Path $Path), $Text, (New-Object System.Text.UTF8Encoding($true)))
}

function Export-TimeSyncReport {
  param([string]$ExportPath, $Summary, [object[]]$Findings, $Raw)
  $prefix = $ExportPath -replace '\.[^\\/.]*$', ''
  Save-Csv -InputObject @($Summary) -Path ($prefix + '_summary.csv')
  Save-Csv -InputObject $Findings -Path ($prefix + '_findings.csv')
  Export-TimeSyncText -Path ($prefix + '_source.txt') -Text $Raw.SourceText
  Export-TimeSyncText -Path ($prefix + '_status.txt') -Text $Raw.StatusVerboseText
  Export-TimeSyncText -Path ($prefix + '_config.txt') -Text $Raw.ConfigText
}

function Get-TimeHealthLabel {
  param([object[]]$Findings)
  if (@($Findings | Where-Object { $_.Severity -eq 'High' }).Count -gt 0) { return 'ATTENTION REQUIRED' }
  if (@($Findings | Where-Object { $_.Severity -eq 'Medium' }).Count -gt 0) { return 'WARNINGS' }
  return 'OK'
}

function Write-TimeSyncSummary {
  param($Summary, [object[]]$Findings, [string]$LoadState)
  $customFields = [ordered]@{
    'W32Time'    = [string]$Summary.W32TimeServiceState
    'Source'     = $(if ($Summary.Source) { $Summary.Source } else { '<n/a>' })
    'Type'       = $(if ($Summary.Type) { $Summary.Type } else { '<n/a>' })
    'NtpServer'  = $(if ($Summary.NtpServer) { $Summary.NtpServer } else { '<n/a>' })
    'ConfigLoad' = $LoadState
    'Health'     = Get-TimeHealthLabel -Findings $Findings
  }
  Write-ConsoleSummary -Summary $Summary -Findings (ConvertTo-ArrayList -InputObject $Findings) `
    -Title 'TimeSync Health Summary' -CustomFields $customFields
}

function Publish-TimeSyncAudit {
  param($Audit, [string]$ExportPath, [bool]$NoSummary, [bool]$Quiet)
  if ($ExportPath) { Invoke-ReportExport -FindingList $Audit.Findings -Summary $Audit.Summary -Export { Export-TimeSyncReport -ExportPath $ExportPath -Summary $Audit.Summary -Findings $Audit.Findings -Raw $Audit.Raw } }
  if (-not ($NoSummary -or $Quiet)) { Write-TimeSyncSummary -Summary $Audit.Summary -Findings $Audit.Findings -LoadState $Audit.ConfigMeta.LoadState }
}

# ----------------------------
# Main
# ----------------------------

function Invoke-TimeSyncAudit {
  param([string]$JsonPath, [string]$CommonPath, [bool]$Remediate, [bool]$StartRequested, [System.Management.Automation.PSCmdlet]$Cmdlet)
  $findings = Get-FindingsList
  $configState = Get-TimeSyncConfigState -Findings $findings -JsonPath $JsonPath -CommonPath $CommonPath
  $service = $null
  $registry = [pscustomobject]@{ Type = $null; NtpServer = $null; NtpClientEnabled = $null }
  $raw = [pscustomobject]@{ SourceText = $null; StatusVerboseText = $null; ConfigText = $null }
  if ($null -ne $configState.Config) {
    Ensure-Exe -Name 'w32tm.exe' | Out-Null
    $service = Update-TimeService -Findings $findings -Remediate $Remediate -StartRequested $StartRequested -Cmdlet $Cmdlet
    $registry = Get-TimeRegistryState -Findings $findings
    Test-TimeRegistryState -Findings $findings -State $registry
    $raw = Get-W32tmEvidence -Findings $findings -Service $service -Config $configState.Config
  }
  [pscustomobject]@{
    Findings   = $findings
    Summary    = [pscustomobject]@{
      ComputerName        = $env:COMPUTERNAME
      Timestamp           = Get-Date
      W32TimeServiceState = $(if ($service) { $service.Status } else { $null })
      Type                = $registry.Type
      NtpServer           = $registry.NtpServer
      NtpClientEnabled    = $registry.NtpClientEnabled
      Source              = $raw.SourceText
      FindingsCount       = $findings.Count
    }
    Raw        = $raw
    ConfigUsed = $configState.Config
    ConfigMeta = [pscustomobject]@{ LoadState = $configState.LoadState; LoadDetail = $configState.LoadDetail }
  }
}

$audit = Invoke-TimeSyncAudit -JsonPath $ConfigJsonPath -CommonPath $ConfigPath -Remediate ($Mode -eq 'Remediate') -StartRequested ([bool]$AutoStartService) -Cmdlet $PSCmdlet
Publish-TimeSyncAudit -Audit $audit -ExportPath $ExportPath -NoSummary ([bool]$NoConsoleSummary) -Quiet ([bool]$Quiet)

$resultToken = Get-OpenFindingResultToken -Findings $audit.Findings -Strict:$Strict -Failed:($audit.ConfigMeta.LoadState -eq 'Invalid')
$v2Result = Get-V2ResultObject -ScriptName '34-TimeSync-Health.ps1' -Mode $Mode -Result $resultToken -Findings $audit.Findings -Summary $audit.Summary -Metadata @{ Raw = $audit.Raw; ConfigUsed = $audit.ConfigUsed; ConfigMeta = $audit.ConfigMeta }
Write-ResultObject -ResultObject $v2Result -OutputFormat $OutputFormat -OutputPath $OutputPath
if ($PassThru) { $v2Result }
exit (Get-V2ExitCode -Result $resultToken)
