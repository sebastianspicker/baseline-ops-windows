#requires -version 5.1
<#
.SYNOPSIS
Backup/Restore readiness baseline audit (no third-party tools).

.DESCRIPTION
Best-practice split:
- Pipeline output: only one structured object (Summary, Findings, Indicators, VssRaw).
- Console output: formatted, colorized output using Write-UiLine / Write-Information only.

Checks:
- OS disk free space (rough signal).
- VSS writers: failed states and last errors (common backup root cause).
- Windows Server Backup feature status (server only, if ServerManager is available).
- File History registry presence (client indicator).
- Optional JSON settings. A file that is given but cannot be used fails the run.
- Optional export (CSV + VSS raw output).
- Console summary at the end.

.PARAMETER ExportPath
Optional path prefix for export files. Example: C:\Temp\36-Backup-Readiness-Audit.csv
Creates: *_summary.csv, *_findings.csv, *_indicators.csv, *_vss_writers.txt

.PARAMETER ConfigJsonPath
Optional JSON configuration path supplied with $ConfigJsonPath. Without a path the defaults apply.


.PARAMETER Mode
  This script only audits. 'Remediate' changes nothing and adds a finding.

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
PSCustomObject with Summary, Findings, Indicators, VssRaw.
.EXAMPLE
  .\36-Backup-Readiness-Audit.ps1

#>

[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
  [string]$ExportPath,
  [string]$ConfigJsonPath,
  [ValidateSet('Audit','Remediate')][string]$Mode = 'Audit',
  [string]$ConfigPath,
  [ValidateSet('Console','Json','Csv','None')][string]$OutputFormat = 'Console',
  [string]$OutputPath,
  [switch]$PassThru,
  [switch]$Strict,
  [switch]$Quiet,
  [switch]$NoColor
)

. (Join-Path $PSScriptRoot '_lib/Bootstrap.ps1')
Import-Module (Join-Path $script:LibPath 'Output.psm1') -Force
Import-Module (Join-Path $script:LibPath 'Console.psm1') -Force
Import-Module (Join-Path $script:LibPath 'Common.psm1') -Force -DisableNameChecking
Import-Module (Join-Path $script:LibPath 'Results.psm1') -Force
Import-Module (Join-Path $script:LibPath 'JsonCatalog.psm1') -Force
Import-Module (Join-Path $script:LibPath 'External.psm1') -Force -DisableNameChecking
Import-Module (Join-Path $script:LibPath 'Validation.psm1') -Force
Import-Module (Join-Path $script:LibPath 'Serialization.psm1') -Force

Set-StrictMode -Version Latest
$script:__V2Context = Initialize-V2Context -ScriptName '36-Backup-Readiness-Audit.ps1' -BoundParameters $PSBoundParameters `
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
  $result = Get-V2ResultObject -ScriptName '36-Backup-Readiness-Audit.ps1' -Mode $Mode -Result $unsupportedResult -Findings @() -Summary $summary -Metadata @{ UnsupportedHost = $true }
  Write-ResultObject -ResultObject $result -OutputFormat $OutputFormat -OutputPath $OutputPath
  if ($PassThru) { $result }
  exit (Get-V2ExitCode -Result $unsupportedResult)
}

# -------------------- Configuration --------------------

function Get-DefaultConfig {
  [CmdletBinding()]
  param()

  [pscustomobject]@{
    MinOsFreeGB               = 10
    TreatUnparsedVssAsFinding = $true

    VssFailedNoErrorSeverity  = 'Medium'
    VssFailedErrorSeverity    = 'High'

    ConsoleTopFindings        = 10
    ConsoleUseInformation     = $false  # If $true, prefer Write-Information; Write-UiLine used for colors anyway.
  }
}

function Set-BackupSetting {
  param($Config, [string]$Name, $Value)
  $valid = switch ($Config.$Name.GetType().Name) {
    'Boolean' { $Value -is [bool] }
    'String' { $Value -is [string] -and $Value -in 'Info', 'Low', 'Medium', 'High' }
    default { ($Value -is [int] -or $Value -is [long]) -and $Value -ge 1 }
  }
  if (-not $valid) { throw "Configuration file cannot be used: $Name has an unusable value." }
  $Config.$Name = $Value
}

function Read-BackupConfig {
  param([string]$JsonPath, [string]$CommonPath)
  if ($JsonPath -and $CommonPath -and $JsonPath -ne $CommonPath) { throw '-ConfigPath and -ConfigJsonPath name different files.' }
  $config = Get-DefaultConfig
  $user = Read-RequiredJsonFile -Path $(if ($JsonPath) { $JsonPath } else { $CommonPath })
  foreach ($name in @($config.PSObject.Properties | ForEach-Object { $_.Name })) {
    Set-BackupSetting -Config $config -Name $name -Value (Get-OptionalProperty -Object $user -Name $name -Default $config.$name)
  }
  return $config
}

# -------------------- OS disk --------------------

function Get-OsDiskInfo {
  param($Findings)

  try {
    $driveId = $env:SystemDrive
    if ([string]::IsNullOrWhiteSpace($driveId)) { throw "SystemDrive is empty." }
    $driveId = $driveId.TrimEnd('\')
    # S10 fix: escape single quotes to prevent WQL injection via manipulated env var
    $escapedDriveId = $driveId -replace "'", "''"

    $d = Get-CimInstance -ClassName Win32_LogicalDisk -Filter ("DeviceID='{0}'" -f $escapedDriveId) -ErrorAction Stop
    if (-not $d) { throw "Win32_LogicalDisk returned no result for $driveId" }

    [pscustomobject]@{
      DeviceID = $d.DeviceID
      FreeGB   = [math]::Round(($d.FreeSpace / 1GB), 2)
      SizeGB   = [math]::Round(($d.Size / 1GB), 2)
    }
  }
  catch {
    Add-Finding -FindingList $Findings -Code 'BKP-OsDiskQueryFailed' -Severity 'Medium' `
      -Message 'OS disk could not be queried via CIM.' `
      -Extra @{
        Evidence    = $_.Exception.Message
        Remediation = 'Check CIM/WMI health and permissions; retry.'
      }
    return $null
  }
}

function Test-OsDiskFree {
  param($Findings, $OsInfo, [int]$MinimumGB)
  if ($null -eq $OsInfo -or $OsInfo.FreeGB -ge $MinimumGB) { return }
  Add-Finding -FindingList $Findings -Code 'BKP-OsDiskLowFree' -Severity 'High' `
    -Message ("OS disk free space is low: {0}GB of {1}GB." -f $OsInfo.FreeGB, $OsInfo.SizeGB) `
    -Extra @{
      Evidence    = ("Drive={0}; ThresholdGB={1}" -f $OsInfo.DeviceID, $MinimumGB)
      Remediation = 'Free up space or extend the volume; backups and VSS require free space.'
    }
}

# -------------------- VSS writers --------------------

function Get-VssWriterOutput {
  param($Findings)
  try {
    $vss = Invoke-NativeCommand -Command 'vssadmin.exe' -Arguments @('list','writers') -CaptureOutput -Quiet -TimeoutSeconds 60 -MaxOutputBytes 1048576
    if ($null -eq $vss -or -not $vss.Success -or $vss.TimedOut -or $vss.OutputTruncated -or $vss.StderrTruncated) { throw 'vssadmin writer query timed out, failed, or produced truncated output.' }
    return [pscustomobject]@{ Raw = ([string]$vss.Stdout).Trim(); Queried = $true }
  } catch {
    Add-Finding -FindingList $Findings -Code 'BKP-VSSQueryFailed' -Severity 'Medium' `
      -Message 'VSS writers could not be checked.' `
      -Extra @{ Evidence = $_.Exception.Message; Remediation = 'Run elevated; verify "vssadmin list writers" manually.' }
    return [pscustomobject]@{ Raw = $_.Exception.Message; Queried = $false }
  }
}

# The labels are translated; the quoted name, the state number and the line order are not.
function ConvertTo-VssWriter {
  param([string]$Block)
  $name = [regex]::Match($Block, "^\S[^:\r\n]*:\s*'(.*)'")
  if (-not $name.Success) { return }
  $state = [regex]::Match($Block, '(?m)^\s+[^:\r\n]+:\s*\[(\d+)\]\s*([^\r\n]*?)\s*\r?$\n?(?:\s+[^:\r\n]+:\s*([^\r\n]*?)\s*(?:\r?\n|$))?')
  [pscustomobject]@{
    Name      = $name.Groups[1].Value
    StateCode = $(if ($state.Success) { [int]$state.Groups[1].Value } else { $null })
    State     = $state.Groups[2].Value
    LastError = $state.Groups[3].Value
    RawBlock  = $Block.Trim()
  }
}

function Get-VssWriterList {
  param([string]$Text)
  foreach ($block in ($Text -split "(?m)(?=^\S[^:\r\n]*:\s*'[^\r\n]*'\s*$)")) {
    ConvertTo-VssWriter -Block $block
  }
}

# vssadmin gives the last error only as text, in the language of Windows. These are the texts for "none".
function Test-VssNoError {
  param([AllowNull()][string]$Text)
  return ($Text -in 'No error', 'Kein Fehler')
}

# $true when the error texts are in a language that can be judged.
function Test-VssErrorTextKnown {
  param([AllowEmptyCollection()][object[]]$Writers)
  if ((Get-UICulture).TwoLetterISOLanguageName -in 'en', 'de') { return $true }
  return (@($Writers | Where-Object { Test-VssNoError -Text $_.LastError }).Count -gt 0)
}

function Add-VssErrorTextNote {
  param($Findings, [AllowEmptyCollection()][object[]]$Writers)
  if ($Writers.Count -eq 0) { return }
  # Healthy writers all show the same text. A second text means that at least one of them reports an error.
  $texts = @($Writers | Where-Object { $_.StateCode -lt 6 } | ForEach-Object { $_.LastError } | Select-Object -Unique)
  $severity = if ($texts.Count -gt 1) { 'Medium' } else { 'Info' }
  Add-Finding -FindingList $Findings -Code 'BKP-VSSErrorTextNotJudged' -Severity $severity `
    -Message ('The state of every VSS writer was checked, but not the last error text in this language: {0}' -f ($texts -join '; '))
}

function Test-VssWriter {
  param($Findings, $Writer, $Config, [bool]$ErrorTextKnown = $true)
  $extra = @{
    Evidence    = ("State=[{0}] {1}; LastError={2}" -f $Writer.StateCode, $Writer.State, $Writer.LastError)
    Remediation = 'Check related services and Event Logs (Application/System) for VSS/VolSnap errors.'
  }
  if ($null -eq $Writer.StateCode) {
    Add-Finding -FindingList $Findings -Code 'BKP-VSSWritersUnparsed' -Severity 'Medium' -Message ("VSS writer state could not be checked: {0}" -f $Writer.Name) -Extra $extra
    return
  }
  $hasError = -not (Test-VssNoError -Text $Writer.LastError)
  # States 6 and higher are the "failed at ..." states of VSS_WRITER_STATE.
  if ($Writer.StateCode -ge 6) {
    $severity = if ($hasError) { $Config.VssFailedErrorSeverity } else { $Config.VssFailedNoErrorSeverity }
    Add-Finding -FindingList $Findings -Code 'BKP-VSSWriterFailed' -Severity $severity -Message ("VSS writer state is Failed: {0}" -f $Writer.Name) -Extra $extra
  } elseif ($hasError -and $ErrorTextKnown) {
    Add-Finding -FindingList $Findings -Code 'BKP-VSSWriterError' -Severity $Config.VssFailedErrorSeverity -Message ("VSS writer reports a last error: {0} ({1})" -f $Writer.Name, $Writer.LastError) -Extra $extra
  }
}

function Test-VssWriterState {
  param($Findings, $Config)
  $output = Get-VssWriterOutput -Findings $Findings
  $writers = @(if ($output.Queried) { Get-VssWriterList -Text $output.Raw })
  if ($output.Queried -and $writers.Count -eq 0 -and $Config.TreatUnparsedVssAsFinding) {
    Add-Finding -FindingList $Findings -Code 'BKP-VSSWritersUnparsed' -Severity 'Low' `
      -Message 'VSS writer output could not be parsed (permissions or unexpected output).' `
      -Extra @{ Evidence = $output.Raw; Remediation = 'Run elevated; verify "vssadmin list writers" manually.' }
  }
  $textKnown = Test-VssErrorTextKnown -Writers $writers
  if (-not $textKnown) { Add-VssErrorTextNote -Findings $Findings -Writers $writers }
  foreach ($writer in $writers) { Test-VssWriter -Findings $Findings -Writer $writer -Config $Config -ErrorTextKnown $textKnown }
  [pscustomobject]@{ Raw = $output.Raw; Writers = $writers }
}

# -------------------- Backup indicators --------------------

function Get-WsbStatus {
  param($Findings)

  if (-not (Get-Command -Name Get-WindowsFeature -ErrorAction SilentlyContinue)) { return 'Unknown' }
  try {
    $feat = Get-WindowsFeature -Name Windows-Server-Backup -ErrorAction Stop
    if ($feat.Installed) { return 'Installed' }
    return 'NotInstalled'
  }
  catch {
    Add-Finding -FindingList $Findings -Code 'BKP-WSBQueryFailed' -Severity 'Low' `
      -Message 'Windows Server Backup feature status could not be determined.' `
      -Extra @{
        Evidence    = $_.Exception.Message
        Remediation = 'Ensure ServerManager module is available and permissions are sufficient.'
      }
    return 'Unknown'
  }
}

function Test-FileHistoryKey {
  param($Findings, [string]$Path)
  try {
    return Test-Path -LiteralPath $Path -ErrorAction Stop
  } catch {
    Add-Finding -FindingList $Findings -Code 'BKP-FileHistoryQueryFailed' -Severity 'Low' -Message 'File History presence could not be checked.' -Extra @{ Evidence = $_.Exception.Message }
    return $null
  }
}

function Add-BackupIndicatorFindings {
  param($Findings, [string]$WsbStatus, [AllowNull()]$FileHistoryPresent)
  if ($WsbStatus -eq 'NotInstalled') {
    Add-Finding -FindingList $Findings -Code 'BKP-WSBNotInstalled' -Severity 'Info' `
      -Message 'Windows Server Backup feature is not installed (only relevant if expected).' `
      -Extra @{
        Evidence    = 'Get-WindowsFeature Windows-Server-Backup'
        Remediation = 'Install the feature or validate the third-party backup solution.'
      }
  }
  if (-not $FileHistoryPresent -and $WsbStatus -ne 'Installed') {
    Add-Finding -FindingList $Findings -Code 'BKP-NoNativeBackupIndicator' -Severity 'Info' `
      -Message 'No clear indicator of Windows Server Backup or File History (baseline only).' `
      -Extra @{
        Evidence    = ("WSBStatus={0}; FileHistoryKeyPresent={1}" -f $WsbStatus, $FileHistoryPresent)
        Remediation = 'Confirm a backup product exists and perform a restore test.'
      }
  }
}

# -------------------- Main (structured pipeline output only) --------------------

function Invoke-BackupChecks {
  param($Findings, $Config, $Indicators)
  $osInfo = Get-OsDiskInfo -Findings $Findings
  Test-OsDiskFree -Findings $Findings -OsInfo $osInfo -MinimumGB $Config.MinOsFreeGB
  if ($osInfo) {
    $Indicators.OsFreeGB = $osInfo.FreeGB
    $Indicators.OsSizeGB = $osInfo.SizeGB
  }
  $vss = Test-VssWriterState -Findings $Findings -Config $Config
  $Indicators.VssWritersCount = @($vss.Writers).Count
  $Indicators.WSBStatus = Get-WsbStatus -Findings $Findings
  $Indicators.FileHistoryKey = Test-FileHistoryKey -Findings $Findings -Path $Indicators.FileHistoryKeyPath
  Add-BackupIndicatorFindings -Findings $Findings -WsbStatus $Indicators.WSBStatus -FileHistoryPresent $Indicators.FileHistoryKey
  return $vss.Raw
}

function Export-BackupReport {
  param([string]$ExportPath, $Summary, $Findings, $Indicators, [string]$VssRaw)

  try {
    $prefix = $ExportPath -replace '\.[^\\/.]*$', ''
    Save-Csv -InputObject @($Summary) -Path ($prefix + '_summary.csv')
    Save-Csv -InputObject $Findings.ToArray() -Path ($prefix + '_findings.csv')
    Save-Csv -InputObject @($Indicators) -Path ($prefix + '_indicators.csv')
    $textPath = $prefix + '_vss_writers.txt'
    if (-not (Initialize-SafeOutputFilePath -Path $textPath)) { throw "Export path is not a safe local file: $textPath" }
    [IO.File]::WriteAllText((Resolve-FileSystemProviderPath -Path $textPath), $VssRaw, (New-Object System.Text.UTF8Encoding($true)))
  }
  catch {
    Add-Finding -FindingList $Findings -Code 'BKP-ExportFailed' -Severity 'Low' `
      -Message 'Export failed.' `
      -Extra @{
        Evidence    = $_.Exception.Message
        Remediation = 'Check path permissions and disk space, then retry.'
      }
  }
}

function Write-BackupSummary {
  param($Summary, $Findings, $Indicators)
  $osDiskStr = if ($null -eq $Indicators.OsFreeGB -or $null -eq $Indicators.OsSizeGB) { '<unavailable>' }
    else { "{0}  Free {1} GB / {2} GB (Min {3} GB)" -f $Indicators.OsDrive, $Indicators.OsFreeGB, $Indicators.OsSizeGB, $Indicators.MinOsFreeGB }
  $customFields = [ordered]@{
    'OSDisk'   = $osDiskStr
    'VSS'      = ("Writers detected = {0}" -f $Indicators.VssWritersCount)
    'WSB'      = [string]$Indicators.WSBStatus
    'FileHist' = [string]$Indicators.FileHistoryKey
  }
  Write-ConsoleSummary -Summary $Summary -Findings (ConvertTo-ArrayList -InputObject $Findings) `
    -Title 'Backup Readiness Audit (Baseline)' -CustomFields $customFields
}

function Invoke-BackupAudit {
  param([string]$JsonPath, [string]$CommonPath, [string]$Mode)
  $findings = Get-FindingsList
  $config = $null
  try {
    $config = Read-BackupConfig -JsonPath $JsonPath -CommonPath $CommonPath
  } catch {
    Add-Finding -FindingList $findings -Code 'BKP-ConfigJsonInvalid' -Severity 'High' -Message ("Nothing was checked. {0}" -f $_.Exception.Message)
  }
  if ($Mode -eq 'Remediate') {
    Add-Finding -FindingList $findings -Code 'BKP-ModeDowngradeToAudit' -Severity 'Medium' -Message 'Remediate mode is not supported by this script; running in audit behavior.'
  }
  $indicators = New-BackupIndicatorRecord -ConfigPathUsed $(if ($JsonPath) { $JsonPath } else { $CommonPath })
  $vssRaw = ''
  if ($config) {
    $indicators.MinOsFreeGB = $config.MinOsFreeGB
    $vssRaw = Invoke-BackupChecks -Findings $findings -Config $config -Indicators $indicators
  }
  $summary = [pscustomobject]@{ ComputerName = $env:COMPUTERNAME; FindingsCount = $findings.Count; Timestamp = Get-Date }
  [pscustomobject]@{ Findings = $findings; Summary = $summary; Indicators = $indicators; VssRaw = $vssRaw; Failed = ($null -eq $config) }
}

function New-BackupIndicatorRecord {
  param([string]$ConfigPathUsed)
  [pscustomobject]@{
    ComputerName       = $env:COMPUTERNAME
    OsDrive            = $env:SystemDrive
    OsFreeGB           = $null
    OsSizeGB           = $null
    VssWritersCount    = 0
    WSBStatus          = 'Unknown'
    FileHistoryKeyPath = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\FileHistory'
    FileHistoryKey     = $null
    # Keep the caller-provided path as configured.
    ConfigJsonPath     = $(if ($ConfigPathUsed) { $ConfigPathUsed } else { $null })
    MinOsFreeGB        = $null
  }
}

function Publish-BackupAudit {
  param($Audit, [string]$ExportPath, [bool]$Quiet)
  if ($ExportPath) {
    Export-BackupReport -ExportPath $ExportPath -Summary $Audit.Summary -Findings $Audit.Findings -Indicators $Audit.Indicators -VssRaw $Audit.VssRaw
    # Refresh counts in case export added a finding.
    $Audit.Summary.FindingsCount = $Audit.Findings.Count
  }
  if (-not $Quiet) { Write-BackupSummary -Summary $Audit.Summary -Findings $Audit.Findings -Indicators $Audit.Indicators }
}

$audit = Invoke-BackupAudit -JsonPath $ConfigJsonPath -CommonPath $ConfigPath -Mode $Mode
Publish-BackupAudit -Audit $audit -ExportPath $ExportPath -Quiet ([bool]$Quiet)

# V2 output contract
$findingsOut = $audit.Findings.ToArray()
$resultToken = Get-OpenFindingResultToken -Findings $findingsOut -Strict:$Strict -Failed:$audit.Failed
$v2Result = Get-V2ResultObject -ScriptName '36-Backup-Readiness-Audit.ps1' -Mode $Mode -Result $resultToken -Findings $findingsOut -Summary $audit.Summary -Metadata @{ Indicators = $audit.Indicators }
Write-ResultObject -ResultObject $v2Result -OutputFormat $OutputFormat -OutputPath $OutputPath
if ($PassThru) { $v2Result }
exit (Get-V2ExitCode -Result $resultToken)
