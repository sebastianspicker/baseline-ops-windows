#Requires -RunAsAdministrator
#requires -version 5.1
<#
.SYNOPSIS
Reports certificate auto-enrollment errors and expiring or expired machine certificates; -Mode Remediate triggers auto-enrollment.

.DESCRIPTION
Output model (best practice):
- Pipeline output: structured object(s) only (PSCustomObject) unless -Quiet is used.
- Console output: formatted summary via Write-UiLine only, with no text written to the pipeline.

Audit changes nothing. -Mode Remediate runs 'certutil -pulse', which can request and renew certificates, after a
confirmation. Error events of the last hours, a log that cannot be read, and certificates that expire or have expired
are findings. A certificate store that cannot be read ends as FAIL.

.PARAMETER WarnDays
Certificates expiring within <= WarnDays are reported.

.PARAMETER HoursBack
How far back to query event logs.

.PARAMETER ExportPath
Optional base file path for CSV export (suffixes _summary/_events/_expiring are appended).
This destination must be supplied explicitly; JSON ExportPath is ignored.

.PARAMETER ConfigPath
Optional JSON config path. Keys: WarnDays, HoursBack, RequirePrivateKey, IncludeExpired, LogName. The command line
wins. A file that cannot be used (missing, empty, invalid, unusable value) ends the run as FAIL.

.PARAMETER IncludeExpired
Report already expired certificates. This is the default; use -IncludeExpired:$false to leave them out.

.PARAMETER RequirePrivateKey
Only report certificates that have a private key (recommended).

.PARAMETER NoPulse
Never run 'certutil -pulse'. -NoPulse:$false in Audit mode gives a finding, because Audit does not run it.

.PARAMETER NoConsoleSummary
Do not print the console summary block.

.PARAMETER Quiet
Suppress console output.

.PARAMETER Mode
  Execution mode. 'Audit' reports only; 'Remediate' also triggers auto-enrollment.

.PARAMETER OutputFormat
  Output format: Console, Json, Csv, or None.

.PARAMETER OutputPath
  File path for Json/Csv output.

.PARAMETER PassThru
  Emit structured v2 result object to pipeline.

.PARAMETER Strict
  Treat warnings as failures.

.PARAMETER NoColor
  Disable colored output.


.OUTPUTS
  None by default.
  When -PassThru is used, emits a PSCustomObject v2 result with Script, Mode, Result, Findings, Summary, and Metadata properties.

.EXAMPLE
  .\24-Cert-AutoEnrollment-Health.ps1

#>


[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
  [ValidateRange(1, 3650)]
  [int]$WarnDays = 30,

  [ValidateRange(1, 168)]
  [int]$HoursBack = 24,

  [string]$ExportPath,

  [string]$ConfigPath,

  [switch]$IncludeExpired,

  [bool]$RequirePrivateKey = $true,

  [switch]$NoPulse,

  [switch]$NoConsoleSummary,

  [switch]$Quiet

,
  [ValidateSet('Audit','Remediate')][string]$Mode = 'Audit',
  [ValidateSet('Console','Json','Csv','None')][string]$OutputFormat = 'Console',
  [string]$OutputPath,
  [switch]$PassThru,
  [switch]$Strict,
  [switch]$NoColor
)

. (Join-Path $PSScriptRoot '_lib/Bootstrap.ps1')
function Initialize-Capability24Runtime {
  param($EntryBoundParameters)
  $RunState = @{
    ExportPath = $ExportPath
    IncludeExpired = [bool]$IncludeExpired
    RequirePrivateKey = $RequirePrivateKey
    WarnDays = $WarnDays
    HoursBack = $HoursBack
    Mode = $Mode
    NoPulse = [bool]$NoPulse
    PulseRequested = ($EntryBoundParameters.ContainsKey('NoPulse') -and -not $NoPulse)
    failed = $false
    autoEnrollTriggered = $false
    autoEnrollError = $null
    certReadError = $null
    certOut = @()
    result = $null
  }
Import-Module (Join-Path $script:LibPath 'Output.psm1') -Force
Import-Module (Join-Path $script:LibPath 'Common.psm1') -Force -DisableNameChecking
Import-Module (Join-Path $script:LibPath 'JsonCatalog.psm1') -Force
Import-Module (Join-Path $script:LibPath 'Results.psm1') -Force
Import-Module (Join-Path $script:LibPath 'External.psm1') -Force -DisableNameChecking
Import-Module (Join-Path $script:LibPath Serialization.psm1) -Force
. (Join-Path $PSScriptRoot 'internal/24-Cert-AutoEnrollment-Health.helpers.ps1')


Set-StrictMode -Version Latest
$script:__V2Context = Initialize-V2Context -ScriptName '24-Cert-AutoEnrollment-Health.ps1' -BoundParameters $EntryBoundParameters `
  -Values @{ Mode = $Mode; ConfigPath = $ConfigPath; OutputFormat = $OutputFormat; OutputPath = $OutputPath; PassThru = $PassThru; Strict = $Strict; Quiet = $Quiet; NoColor = $NoColor; DeriveRemediate = $false }
if ($script:__V2Context.Quiet) { $InformationPreference = 'SilentlyContinue'; $VerbosePreference = 'SilentlyContinue' }
$script:NoColor = [bool]$script:__V2Context.NoColor
$ErrorActionPreference = 'Stop'

$RunState.isWindowsHost = ($env:OS -eq 'Windows_NT')
  $script:RunState = $RunState
}

. Initialize-Capability24Runtime -EntryBoundParameters $PSBoundParameters
if (-not $RunState.isWindowsHost) {
  $summary = [pscustomobject]@{
    ComputerName = $env:COMPUTERNAME
    Timestamp    = Get-Date
    Mode         = $Mode
    Supported    = $false
    Notes        = @('Skipped: this script is only supported on Windows hosts.')
  }
  $unsupportedResult = if ($Strict) { 'FAIL' } else { 'WARN' }
  $RunState.result = Get-V2ResultObject -ScriptName '24-Cert-AutoEnrollment-Health.ps1' -Mode $Mode -Result $unsupportedResult -Findings @() -Summary $summary -Metadata @{ UnsupportedHost = $true }
  Write-ResultObject -ResultObject $RunState.result -OutputFormat $OutputFormat -OutputPath $OutputPath
  if ($PassThru) { $RunState.result }
  exit (Get-V2ExitCode -Result $unsupportedResult)
}

$script:Findings = Get-FindingsList

function Get-HealthStatus {
  param([Parameter(Mandatory)]$ResultObject)

  if ($ResultObject.CertificateReadError -or $ResultObject.EventQueryMode -eq 'None') { return 'Error' }
  $errorEvents = $ResultObject.PSObject.Properties['ErrorEventsFound']
  $signals = @(
    (-not $ResultObject.NoPulse -and $ResultObject.AutoEnrollmentError)
    ($ResultObject.ExpiringCertsFound -gt 0)
    [bool]$ResultObject.EventQueryError
    ($errorEvents -and $errorEvents.Value -gt 0)
  )
  if ($signals -contains $true) { return 'Warning' }

  'OK'
}


function Show-ConsoleSummarySection01 {
  param([hashtable]$RunState)
$status = Get-HealthStatus -ResultObject $RunState.ResultObject

  $statusColor = 'Green'
  if ($status -eq 'Warning') { $statusColor = 'Yellow' }
  if ($status -eq 'Error')   { $statusColor = 'Red' }

  $headline = "Certificate AutoEnrollment Health"
  $line = ('=' * ($headline.Length + 10))

  Write-UiLine ""
  Write-UiLine $line -ForegroundColor DarkGray
  Write-UiLine ("===  {0}  ===" -f $headline) -ForegroundColor Cyan
  Write-UiLine $line -ForegroundColor DarkGray

  Write-KeyValue -Key 'Status' -Value $status -KeyColor Gray -ValueColor $statusColor
  Write-KeyValue -Key 'ComputerName' -Value $RunState.ResultObject.ComputerName -KeyColor Gray -ValueColor White
  Write-KeyValue -Key 'Timestamp' -Value ([string]$RunState.ResultObject.Timestamp) -KeyColor Gray -ValueColor White

  Write-UiLine ""
  Write-UiLine "Configuration" -ForegroundColor Cyan
  Write-UiLine ('-' * 40) -ForegroundColor DarkGray

  $cfgLoadedColor = 'Warning'
  if ($RunState.ResultObject.ConfigLoaded) { $cfgLoadedColor = 'Green' }
  Write-KeyValue -Key 'ConfigLoaded' -Value ([string]$RunState.ResultObject.ConfigLoaded) -ValueColor $cfgLoadedColor

  if ($RunState.ResultObject.ConfigPath) {
    Write-KeyValue -Key 'ConfigPath' -Value $RunState.ResultObject.ConfigPath -ValueColor DarkGray
  }

  Write-UiLine ""
  Write-UiLine "AutoEnrollment" -ForegroundColor Cyan
  Write-UiLine ('-' * 40) -ForegroundColor DarkGray
}

function Write-CertPulseSummary {
  param([Parameter(Mandatory)]$ResultObject)

  if ($ResultObject.NoPulse) { Write-KeyValue -Key 'Pulse' -Value 'Skipped (NoPulse)' -ValueColor DarkGray; return }
  if (-not $ResultObject.AutoEnrollmentTriggered -and -not $ResultObject.AutoEnrollmentError) { Write-KeyValue -Key 'Pulse' -Value 'Not run' -ValueColor DarkGray; return }
  $pulseColor = if ($ResultObject.AutoEnrollmentTriggered) { 'Green' } else { 'Red' }
  Write-KeyValue -Key 'PulseTriggered' -Value ([string]$ResultObject.AutoEnrollmentTriggered) -ValueColor $pulseColor
  if ($ResultObject.AutoEnrollmentError) { Write-KeyValue -Key 'PulseError' -Value $ResultObject.AutoEnrollmentError -ValueColor Red }
}

function Show-ConsoleSummarySection02 {
  param([hashtable]$RunState)
  Write-CertPulseSummary -ResultObject $RunState.ResultObject

  Write-UiLine ""
  Write-UiLine "Event Log" -ForegroundColor Cyan
  Write-UiLine ('-' * 40) -ForegroundColor DarkGray

  $modeColor = 'Warning'
  if ($RunState.ResultObject.EventQueryMode -eq 'Operational') { $modeColor = 'Green' }
  if ($RunState.ResultObject.EventQueryMode -eq 'None') { $modeColor = 'Red' }
  Write-KeyValue -Key 'QueryMode' -Value $RunState.ResultObject.EventQueryMode -ValueColor $modeColor

  Write-KeyValue -Key 'LogNameUsed' -Value ([string]$RunState.ResultObject.LogNameUsed) -ValueColor White
  Write-KeyValue -Key 'HoursBack' -Value ([string]$RunState.ResultObject.HoursBack) -ValueColor White

  $RunState.eventsColor = 'Gray'
}

function Show-ConsoleSummarySection03 {
  param([hashtable]$RunState)
if ($RunState.ResultObject.EventsFound -gt 0) { $RunState.eventsColor = 'Warning' }
  Write-KeyValue -Key 'EventsFound' -Value ([string]$RunState.ResultObject.EventsFound) -ValueColor $RunState.eventsColor

  if ($RunState.ResultObject.EventQueryError) {
    Write-KeyValue -Key 'EventQueryError' -Value $RunState.ResultObject.EventQueryError -ValueColor DarkYellow
  }

  Write-UiLine ""
  Write-UiLine "Certificates (LocalMachine\\My)" -ForegroundColor Cyan
  Write-UiLine ('-' * 40) -ForegroundColor DarkGray

  Write-KeyValue -Key 'WarnDays' -Value ([string]$RunState.ResultObject.WarnDays) -ValueColor White
  Write-KeyValue -Key 'IncludeExpired' -Value ([string]$RunState.ResultObject.IncludeExpired) -ValueColor White
  Write-KeyValue -Key 'RequirePrivateKey' -Value ([string]$RunState.ResultObject.RequirePrivateKey) -ValueColor White

  $expColor = 'Green'
  if ($RunState.ResultObject.ExpiringCertsFound -gt 0) { $expColor = 'Yellow' }
  Write-KeyValue -Key 'ExpiringCertsFound' -Value ([string]$RunState.ResultObject.ExpiringCertsFound) -ValueColor $expColor

  if ($RunState.ResultObject.CertificateReadError) {
    Write-KeyValue -Key 'CertificateReadError' -Value $RunState.ResultObject.CertificateReadError -ValueColor Red
  }

  Write-UiLine ""
  Write-UiLine "Export" -ForegroundColor Cyan
  Write-UiLine ('-' * 40) -ForegroundColor DarkGray

  if ($RunState.ResultObject.ExportBasePath) {
    Write-KeyValue -Key 'CSV Export' -Value 'Enabled' -ValueColor Green
    Write-KeyValue -Key 'ExportBasePath' -Value $RunState.ResultObject.ExportBasePath -ValueColor White
  } else {
    Write-KeyValue -Key 'CSV Export' -Value 'Disabled' -ValueColor DarkGray
  }

  Write-UiLine $line -ForegroundColor DarkGray
  Write-UiLine ""
}

function Show-ConsoleSummary {
  param([Parameter(Mandatory)]$ResultObject, [hashtable]$RunState)
  $RunState.ResultObject = $ResultObject

    . Show-ConsoleSummarySection01 -RunState $RunState
    . Show-ConsoleSummarySection02 -RunState $RunState
    . Show-ConsoleSummarySection03 -RunState $RunState
}

# Defaults + optional JSON config; the command line wins.
function Set-Capability24Settings {
  param($EntryBoundParameters, [hashtable]$RunState)

  $config = Get-CertConfig -Path $ConfigPath
  $RunState.configLoaded = $config.Loaded
  # Expired certificates are reported unless the operator turns that off.
  if (-not $EntryBoundParameters.ContainsKey('IncludeExpired')) { $RunState.IncludeExpired = $true }
  foreach ($name in 'WarnDays','HoursBack','RequirePrivateKey','IncludeExpired') {
    if (-not $EntryBoundParameters.ContainsKey($name) -and $config.Values.ContainsKey($name)) { $RunState[$name] = $config.Values[$name] }
  }
  $RunState.ExportPath = Resolve-OperatorControlledOutputPath -ExplicitPath $RunState.ExportPath `
    -DefaultPath $null -ConfiguredPath ([string]$config.Values['ExportPath']) -SettingName 'ExportPath'
  $RunState.defaultLogName = 'Microsoft-Windows-CertificateServicesClient-AutoEnrollment/Operational'
  $RunState.logName = if ($config.Values.ContainsKey('LogName')) { $config.Values['LogName'] } else { $RunState.defaultLogName }
}

function Read-Capability24State {
  param([hashtable]$RunState)

  $query = Get-AutoEnrollEvents -StartTime (Get-Date).AddHours(-1 * $RunState.HoursBack) `
    -OperationalLogName $RunState.logName -DefaultLogName $RunState.defaultLogName
  $RunState.eventQuery = $query
  $RunState.eventOut = @($query.Events | Select-Object TimeCreated, Id, Level, LevelDisplayName, ProviderName, Message)
  Add-CertEventFinding -EventQuery $query

  try {
    $RunState.certOut = @(Get-ExpiringMachineCertificate -WarnDays $RunState.WarnDays `
        -IncludeExpired $RunState.IncludeExpired -RequirePrivateKey $RunState.RequirePrivateKey)
  } catch {
    $RunState.certReadError = $_.Exception.Message
    $RunState.failed = $true
    Add-Finding -FindingList $script:Findings -Code 'CERT-ReadError' -Severity 'High' `
      -Message ("Certificates could not be checked: {0}" -f $RunState.certReadError)
  }
  Add-CertExpiryFinding -Certificates $RunState.certOut
}

function Set-Capability24Result {
  param([hashtable]$RunState)

  $query = $RunState.eventQuery
  $RunState.result = [pscustomobject]@{
    ComputerName              = $env:COMPUTERNAME
    Timestamp                 = Get-Date

    WarnDays                  = $RunState.WarnDays
    HoursBack                 = $RunState.HoursBack
    IncludeExpired            = [bool]$RunState.IncludeExpired
    RequirePrivateKey         = [bool]$RunState.RequirePrivateKey
    NoPulse                   = [bool]$RunState.NoPulse

    ConfigPath                = $ConfigPath
    ConfigLoaded              = $RunState.configLoaded

    AutoEnrollmentTriggered   = $RunState.autoEnrollTriggered
    AutoEnrollmentError       = $RunState.autoEnrollError

    EventQueryMode            = $query.Mode
    AutoEnrollmentLogName     = $RunState.logName
    LogNameUsed               = $query.LogNameUsed
    OperationalLogAvailable   = [bool]$query.OperationalAvailable
    EventQueryError           = $query.Error
    EventsFound               = $RunState.eventOut.Count
    ErrorEventsFound          = @($RunState.eventOut | Where-Object { $_.Level -in 1, 2 }).Count

    ExpiringCertsFound        = $RunState.certOut.Count
    CertificateReadError      = $RunState.certReadError

    ExportBasePath            = $RunState.ExportPath

    Events                    = $RunState.eventOut
    ExpiringCertificates      = $RunState.certOut
  }
}

function Export-Capability24Csv {
  param([hashtable]$RunState)

  try {
    $folder = Split-Path -Path $RunState.ExportPath -Parent
    if (-not $folder) { $folder = (Get-Location).Path }
    $base = [IO.Path]::GetFileNameWithoutExtension($RunState.ExportPath)
    $summary = $RunState.result | Select-Object * -ExcludeProperty Events, ExpiringCertificates, ErrorEventsFound
    Save-Csv -InputObject @($summary) -Path (Join-Path $folder ($base + '_summary.csv'))
    Save-Csv -InputObject $RunState.eventOut -Path (Join-Path $folder ($base + '_events.csv'))
    Save-Csv -InputObject $RunState.certOut -Path (Join-Path $folder ($base + '_expiring.csv'))
  } catch {
    Add-Finding -FindingList $script:Findings -Code 'CERT-ExportFailed' -Severity 'Medium' -Message ("CSV export failed: {0}" -f $_.Exception.Message)
  }
}

function Invoke-Capability24Main {
  param($EntryBoundParameters, [hashtable]$RunState)

  Set-Capability24Settings -EntryBoundParameters $EntryBoundParameters -RunState $RunState
  Require-Admin
  Invoke-CertificateEnrollmentPulse -RunState $RunState
  Read-Capability24State -RunState $RunState
  Set-Capability24Result -RunState $RunState
  if ($RunState.ExportPath) { Export-Capability24Csv -RunState $RunState }
  if (-not $NoConsoleSummary) {
    Show-ConsoleSummary -ResultObject $RunState.result -RunState $RunState
  }
}

function Invoke-Capability24Run {
  param($EntryBoundParameters, [hashtable]$RunState)

  try {
    Invoke-Capability24Main -EntryBoundParameters $EntryBoundParameters -RunState $RunState
  } catch {
    $RunState.failed = $true
    Add-Finding -FindingList $script:Findings -Code 'CERT-RunFailed' -Severity 'High' -Message ("Certificate check failed: {0}" -f $_.Exception.Message)
    if (-not $RunState.result) { $RunState.result = [pscustomobject]@{ ComputerName = $env:COMPUTERNAME; Error = $_.Exception.Message } }
  }
}
Invoke-Capability24Run -EntryBoundParameters $PSBoundParameters -RunState $RunState

# V2 output contract
$resultToken = Get-OpenFindingResultToken -Findings $script:Findings -Strict:$Strict -Failed:$RunState.failed
$v2Result = Get-V2ResultObject -ScriptName '24-Cert-AutoEnrollment-Health.ps1' -Mode $Mode -Result $resultToken -Findings (ConvertTo-ObjectArray -InputObject $script:Findings) -Summary $RunState.result -Metadata @{}
Write-ResultObject -ResultObject $v2Result -OutputFormat $OutputFormat -OutputPath $OutputPath
if ($PassThru) { $v2Result }
exit (Get-V2ExitCode -Result $resultToken)
