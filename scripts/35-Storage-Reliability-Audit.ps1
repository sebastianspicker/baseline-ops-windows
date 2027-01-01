#requires -version 5.1
<#
.SYNOPSIS
Audits physical disks and (if available) storage reliability counters.

.DESCRIPTION
Best-practice output model (PowerShell 5.1):
- Pipeline output: structured objects only (safe for Export-Csv/ConvertTo-Json/Where-Object).
- Console output: all formatting uses Write-UiLine / Write-Information only.

Features:
- Lists PhysicalDisks (status, media, size, bus, identifiers).
- Optionally reads reliability counters (controller/stack dependent).
- Generates findings (health not healthy, operational not OK, counter issues).
- Optional CSV export.
- Optional JSON-driven thresholds. A file that is given but cannot be used fails the run.
- A colorized console summary at the end.

.PARAMETER ExportPath
Optional: Base path/filename for CSV export (suffixes: _summary/_findings/_disks/_reliability).

.PARAMETER ConfigJsonPath
Optional: JSON config path supplied with $ConfigJsonPath. Without a path the defaults apply.
WearWarnPercentRemaining is compared with the used share that the drive reports as Wear (100 = worn out).

.PARAMETER PassThru
If set, writes a single structured result object to the pipeline.

.PARAMETER NoConsole
If set, suppresses console summary output.

.NOTES
Windows PowerShell 5.1 compatible (no ternary operator; avoid List+@() binder edge cases).

.PARAMETER Mode
  This script only audits. 'Remediate' changes nothing and adds a finding.

.PARAMETER ConfigPath
  Same file as -ConfigJsonPath. Two different files fail the run.

.PARAMETER OutputFormat
  Output format: Console, Json, Csv, or None.

.PARAMETER OutputPath
  File path for Json/Csv output.

.PARAMETER Strict
  Treat warnings as failures.

.PARAMETER Quiet
  Suppress console output.

.PARAMETER NoColor
  Disable colored output.


.OUTPUTS
  None by default.
  When -PassThru is used, emits a PSCustomObject v2 result with Script, Mode, Result, Findings, Summary, and Metadata properties.

.EXAMPLE
  .\35-Storage-Reliability-Audit.ps1

#>

[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
  [string]$ExportPath,
  [string]$ConfigJsonPath,
  [switch]$PassThru,
  [switch]$NoConsole,
  [ValidateSet('Audit','Remediate')][string]$Mode = 'Audit',
  [string]$ConfigPath,
  [ValidateSet('Console','Json','Csv','None')][string]$OutputFormat = 'Console',
  [string]$OutputPath,
  [switch]$Strict,
  [switch]$Quiet,
  [switch]$NoColor
)

. (Join-Path $PSScriptRoot '_lib/Bootstrap.ps1')
Import-Module (Join-Path $script:LibPath 'Output.psm1') -Force
Import-Module (Join-Path $script:LibPath 'Common.psm1') -Force -DisableNameChecking
Import-Module (Join-Path $script:LibPath 'Console.psm1') -Force
Import-Module (Join-Path $script:LibPath 'Results.psm1') -Force
Import-Module (Join-Path $script:LibPath 'JsonCatalog.psm1') -Force
Import-Module (Join-Path $script:LibPath 'Validation.psm1') -Force
Import-Module (Join-Path $script:LibPath 'Serialization.psm1') -Force

Set-StrictMode -Version Latest
$script:__V2Context = Initialize-V2Context -ScriptName '35-Storage-Reliability-Audit.ps1' -BoundParameters $PSBoundParameters `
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
  $result = Get-V2ResultObject -ScriptName '35-Storage-Reliability-Audit.ps1' -Mode $Mode -Result $unsupportedResult -Findings @() -Summary $summary -Metadata @{ UnsupportedHost = $true }
  Write-ResultObject -ResultObject $result -OutputFormat $OutputFormat -OutputPath $OutputPath
  if ($PassThru) { $result }
  exit (Get-V2ExitCode -Result $unsupportedResult)
}

# region Configuration

function Get-DefaultConfig {
  # Conservative defaults to reduce false positives.
  [pscustomobject]@{
    Thresholds = [pscustomobject]@{
      TemperatureWarnC          = 55
      TemperatureHighC          = 65
      WearWarnPercentRemaining  = 20
      UncorrectableErrorsHigh   = 1
      ReadErrorsWarn            = 1
      WriteErrorsWarn           = 1
    }
    Output = [pscustomobject]@{
      ConsoleSummaryTopFindings = 10
      ShowDiskTable             = $true
      UseWriteInformation        = $false
    }
  }
}

function Get-StorageConfigValue {
  param($Source, [string]$Name, $Default)
  $value = Get-OptionalProperty -Object $Source -Name $Name -Default $Default
  $valid = if ($Default -is [bool]) { $value -is [bool] } else { ($value -is [int] -or $value -is [long]) -and $value -ge 1 }
  if (-not $valid) { throw "Configuration file cannot be used: $Name has an unusable value." }
  return $value
}

function Merge-StorageConfig {
  param($Defaults, $Config)
  foreach ($section in 'Thresholds', 'Output') {
    $source = Get-OptionalProperty -Object $Config -Name $section
    if ($null -ne $source -and $source -isnot [System.Management.Automation.PSCustomObject]) { throw "Configuration file cannot be used: $section must be a JSON object." }
    foreach ($name in @($Defaults.$section.PSObject.Properties | ForEach-Object { $_.Name })) {
      $Defaults.$section.$name = Get-StorageConfigValue -Source $source -Name $name -Default $Defaults.$section.$name
    }
  }
  if ($Defaults.Thresholds.WearWarnPercentRemaining -gt 100) { throw 'Configuration file cannot be used: WearWarnPercentRemaining must be 1 to 100.' }
  if ($Defaults.Thresholds.TemperatureHighC -lt $Defaults.Thresholds.TemperatureWarnC) { $Defaults.Thresholds.TemperatureHighC = $Defaults.Thresholds.TemperatureWarnC + 10 }
}

function Get-StorageConfig {
  param($Findings, [string]$JsonPath, [string]$CommonPath)
  try {
    if ($JsonPath -and $CommonPath -and $JsonPath -ne $CommonPath) { throw '-ConfigPath and -ConfigJsonPath name different files.' }
    $path = if ($JsonPath) { $JsonPath } else { $CommonPath }
    $config = Get-DefaultConfig
    $user = Read-RequiredJsonFile -Path $path
    if ($null -eq $user) {
      Add-Finding -FindingList $Findings -Code 'CFG-NotFound' -Severity 'Info' -Message 'No config JSON given; using defaults.' -TypeName 'StorageAudit.Finding'
    } else {
      Merge-StorageConfig -Defaults $config -Config $user
    }
    return $config
  } catch {
    Add-Finding -FindingList $Findings -Code 'CFG-InvalidJson' -Severity 'High' -Message ("Nothing was checked. {0}" -f $_.Exception.Message) -TypeName 'StorageAudit.Finding'
    return $null
  }
}

# region Disks

function Get-DiskKey {
  param([Parameter(Mandatory)]$Disk)

  if (-not [string]::IsNullOrWhiteSpace([string]$Disk.UniqueId))     { return "UniqueId:$($Disk.UniqueId)" }
  if ($null -ne $Disk.DeviceId -and "$($Disk.DeviceId)" -ne "")     { return "DeviceId:$($Disk.DeviceId)" }
  if (-not [string]::IsNullOrWhiteSpace([string]$Disk.SerialNumber)) { return "Serial:$($Disk.SerialNumber)" }
  return "Name:$($Disk.FriendlyName)"
}

function Get-PhysicalDiskList {
  param($Findings)
  try {
    $disks = @(Get-PhysicalDisk -ErrorAction Stop)
  } catch {
    Add-Finding -FindingList $Findings -Code 'STO-DiskQueryFailed' -Severity 'High' -Message ("Physical disks could not be checked: {0}" -f $_.Exception.Message) -TypeName 'StorageAudit.Finding'
    return @()
  }
  if ($disks.Count -eq 0) {
    Add-Finding -FindingList $Findings -Code 'STO-NoPhysicalDisks' -Severity 'Medium' -Message 'No physical disk was returned; disk health could not be checked.' -TypeName 'StorageAudit.Finding'
  }
  return $disks
}

function Test-DiskState {
  param($Findings, $Disk, [string]$DiskKey)
  $extra = @{ DiskKey = $DiskKey }
  if ($null -ne $Disk.HealthStatus -and $Disk.HealthStatus -ne 'Healthy') {
    Add-Finding -FindingList $Findings -Code 'STO-HealthNotHealthy' -Severity 'High' -Message ("Disk HealthStatus={0}." -f $Disk.HealthStatus) -TypeName 'StorageAudit.Finding' -Extra $extra
  }
  $op = @($Disk.OperationalStatus)
  if ($op.Count -gt 0 -and ($op -notcontains 'OK')) {
    Add-Finding -FindingList $Findings -Code 'STO-OperationalNotOK' -Severity 'High' -Message ("Disk OperationalStatus={0}." -f ($op -join ',')) -TypeName 'StorageAudit.Finding' -Extra $extra
  }
  if ([string]::IsNullOrWhiteSpace([string]$Disk.SerialNumber)) {
    Add-Finding -FindingList $Findings -Code 'STO-SerialMissing' -Severity 'Info' -Message 'Disk SerialNumber is empty (provider/controller dependent).' -TypeName 'StorageAudit.Finding' -Extra $extra
  }
}

# A counter that the drive does not deliver stays null; it is never 0.
function Get-ReliabilityRow {
  param($Disk, $Counter)
  $row = [ordered]@{ FriendlyName = $Disk.FriendlyName; SerialNumber = $Disk.SerialNumber; UniqueId = $Disk.UniqueId; DeviceId = $Disk.DeviceId }
  foreach ($name in 'Wear', 'Temperature', 'ReadErrorsTotal', 'WriteErrorsTotal', 'ReadErrorsUncorrected', 'WriteErrorsUncorrected', 'PowerOnHours', 'StartStopCycleCount') {
    $row[$name] = Get-OptionalProperty -Object $Counter -Name $name
  }
  $uncorrected = @($row.ReadErrorsUncorrected, $row.WriteErrorsUncorrected | Where-Object { $null -ne $_ })
  $row.UncorrectableErrors = if ($uncorrected.Count -gt 0) { [uint64]($uncorrected | Measure-Object -Sum).Sum } else { $null }
  $result = [pscustomobject]$row
  $result.PSObject.TypeNames.Insert(0, 'StorageAudit.Reliability')
  return $result
}

function Test-DiskTemperature {
  param($Findings, $Row, $Thresholds, [string]$DiskKey)
  if ($null -eq $Row.Temperature) { return }
  if ($Row.Temperature -ge $Thresholds.TemperatureHighC) {
    Add-Finding -FindingList $Findings -Code 'STO-TempHigh' -Severity 'High' -Message ("Temperature={0}C (>= {1}C)." -f $Row.Temperature, $Thresholds.TemperatureHighC) -TypeName 'StorageAudit.Finding' -Extra @{ DiskKey = $DiskKey }
  } elseif ($Row.Temperature -ge $Thresholds.TemperatureWarnC) {
    Add-Finding -FindingList $Findings -Code 'STO-TempWarn' -Severity 'Medium' -Message ("Temperature={0}C (>= {1}C)." -f $Row.Temperature, $Thresholds.TemperatureWarnC) -TypeName 'StorageAudit.Finding' -Extra @{ DiskKey = $DiskKey }
  }
}

function Test-DiskCounter {
  param($Findings, $Value, $Threshold, [string]$Code, [string]$Severity, [string]$Name, [string]$DiskKey)
  if ($null -eq $Value -or $Value -lt $Threshold) { return }
  Add-Finding -FindingList $Findings -Code $Code -Severity $Severity -Message ("{0}={1} (>= {2})." -f $Name, $Value, $Threshold) -TypeName 'StorageAudit.Finding' -Extra @{ DiskKey = $DiskKey }
}

function Test-ReliabilityRow {
  param($Findings, $Row, $Thresholds, [string]$DiskKey)
  Test-DiskTemperature -Findings $Findings -Row $Row -Thresholds $Thresholds -DiskKey $DiskKey
  Test-DiskCounter -Findings $Findings -Value $Row.UncorrectableErrors -Threshold $Thresholds.UncorrectableErrorsHigh -Code 'STO-UncorrectableErrors' -Severity 'High' -Name 'UncorrectableErrors' -DiskKey $DiskKey
  Test-DiskCounter -Findings $Findings -Value $Row.ReadErrorsTotal -Threshold $Thresholds.ReadErrorsWarn -Code 'STO-ReadErrors' -Severity 'Medium' -Name 'ReadErrorsTotal' -DiskKey $DiskKey
  Test-DiskCounter -Findings $Findings -Value $Row.WriteErrorsTotal -Threshold $Thresholds.WriteErrorsWarn -Code 'STO-WriteErrors' -Severity 'Medium' -Name 'WriteErrorsTotal' -DiskKey $DiskKey
  # Wear is the used share of the drive's life: 100 means the estimated limit is reached.
  Test-DiskCounter -Findings $Findings -Value $Row.Wear -Threshold (100 - $Thresholds.WearWarnPercentRemaining) -Code 'STO-WearWarn' -Severity 'Medium' -Name 'Wear (percent used)' -DiskKey $DiskKey
  $missing = @('Temperature', 'Wear', 'ReadErrorsUncorrected', 'WriteErrorsUncorrected' | Where-Object { $null -eq $Row.$_ })
  if ($missing.Count -gt 0) {
    Add-Finding -FindingList $Findings -Code 'STO-CounterNotReported' -Severity 'Info' -Message ("Not reported by the drive: {0}." -f ($missing -join ', ')) -TypeName 'StorageAudit.Finding' -Extra @{ DiskKey = $DiskKey }
  }
}

function Get-DiskReliability {
  param($Findings, $Disk, $Thresholds, [string]$DiskKey)
  try {
    $counter = $Disk | Get-StorageReliabilityCounter -ErrorAction Stop
    if ($null -eq $counter) { throw 'No reliability counter was returned.' }
  } catch {
    Add-Finding -FindingList $Findings -Code 'STO-ReliabilityUnavailable' -Severity 'Medium' -Message ("Reliability counters could not be checked: {0}" -f $_.Exception.Message) -TypeName 'StorageAudit.Finding' -Extra @{ DiskKey = $DiskKey }
    return
  }
  $row = Get-ReliabilityRow -Disk $Disk -Counter $counter
  Test-ReliabilityRow -Findings $Findings -Row $row -Thresholds $Thresholds -DiskKey $DiskKey
  $row
}

# region Main

function Invoke-StorageDiskAudit {
  param($Findings, $Thresholds)
  $disks = @(Get-PhysicalDiskList -Findings $Findings)
  $hasReliability = [bool](Get-Command -Name 'Get-StorageReliabilityCounter' -ErrorAction SilentlyContinue)
  if (-not $hasReliability) {
    Add-Finding -FindingList $Findings -Code 'STO-ReliabilityCmdletMissing' -Severity 'Medium' -Message 'Reliability counters could not be checked: Get-StorageReliabilityCounter is not available.' -TypeName 'StorageAudit.Finding'
  }
  $reliability = @(foreach ($disk in $disks) {
      $key = Get-DiskKey -Disk $disk
      Test-DiskState -Findings $Findings -Disk $disk -DiskKey $key
      if ($hasReliability) { Get-DiskReliability -Findings $Findings -Disk $disk -Thresholds $Thresholds -DiskKey $key }
    })
  [pscustomobject]@{
    Disks       = @($disks | Select-Object FriendlyName, SerialNumber, UniqueId, DeviceId, MediaType, Size, HealthStatus, OperationalStatus, BusType)
    Reliability = $reliability
  }
}

function Export-StorageReport {
  param([string]$ExportPath, $Summary, [object[]]$Findings, $Data)
  $prefix = $ExportPath -replace '\.[^\\/.]*$', ''
  $files = [ordered]@{ summary = @($Summary); findings = $Findings; disks = @($Data.Disks); reliability = @($Data.Reliability) }
  foreach ($name in $files.Keys) { Save-Csv -InputObject $files[$name] -Path ('{0}_{1}.csv' -f $prefix, $name) }
}

function Write-StorageSummary {
  param($Summary, [object[]]$Findings, $Data, [bool]$ShowDiskTable)
  Write-ConsoleSummary -Summary $Summary -Findings (ConvertTo-ArrayList -InputObject $Findings) `
    -CustomFields ([ordered]@{
      PhysicalDisks   = $Summary.PhysicalDisks
      ReliabilityRead = $Summary.ReliabilityRead
    })
  if ($ShowDiskTable -and $Data.Disks.Count -gt 0) {
    Write-DecorativeRule -Title "Physical disks" -Color 'Gray'
    Write-UiLine -Text ((($Data.Disks | Select-Object FriendlyName, MediaType, BusType, HealthStatus, OperationalStatus, Size) |
        Format-Table -AutoSize | Out-String).TrimEnd()) -Color 'Gray'
  }
  if ($Data.Reliability.Count -gt 0) {
    Write-DecorativeRule -Title "Reliability counters (sample fields)" -Color 'Gray'
    Write-UiLine -Text ((($Data.Reliability | Select-Object FriendlyName, Temperature, Wear, UncorrectableErrors, ReadErrorsTotal, WriteErrorsTotal, PowerOnHours |
        Format-Table -AutoSize | Out-String).TrimEnd())) -Color 'Gray'
  }
}

function Invoke-StorageAudit {
  param([string]$JsonPath, [string]$CommonPath, [string]$Mode)
  $findings = Get-FindingsList
  $hasDisks = [bool](Get-Command -Name 'Get-PhysicalDisk' -ErrorAction SilentlyContinue)
  if (-not $hasDisks) {
    Add-Finding -FindingList $findings -Code 'STO-CmdletMissing' -Severity 'Critical' -Message 'Required cmdlet missing: Get-PhysicalDisk (Storage module/OS).' -TypeName 'StorageAudit.Finding'
  }
  $config = Get-StorageConfig -Findings $findings -JsonPath $JsonPath -CommonPath $CommonPath
  if ($Mode -eq 'Remediate') {
    Add-Finding -FindingList $findings -Code 'STO-ModeDowngradeToAudit' -Severity 'Medium' -Message 'Remediate mode is not supported by this script; running in audit behavior.' -TypeName 'StorageAudit.Finding'
  }
  # Without a usable cmdlet or configuration there is nothing to check.
  $blocked = (-not $hasDisks) -or ($null -eq $config)
  $data = [pscustomobject]@{ Disks = @(); Reliability = @() }
  if (-not $blocked) { $data = Invoke-StorageDiskAudit -Findings $findings -Thresholds $config.Thresholds }
  $summary = [pscustomobject]@{
    PSTypeName      = 'StorageAudit.Summary'
    ComputerName    = $env:COMPUTERNAME
    PhysicalDisks   = $data.Disks.Count
    ReliabilityRead = $data.Reliability.Count
    FindingsCount   = $findings.Count
    Timestamp       = Get-Date
  }
  [pscustomobject]@{ Findings = $findings; Summary = $summary; Data = $data; Config = $config; Blocked = $blocked }
}

function Publish-StorageAudit {
  param($Audit, [string]$ExportPath, [bool]$NoSummary, [bool]$Quiet)
  if ($ExportPath) { Invoke-ReportExport -FindingList $Audit.Findings -Summary $Audit.Summary -Export { Export-StorageReport -ExportPath $ExportPath -Summary $Audit.Summary -Findings $Audit.Findings -Data $Audit.Data } }
  if ($NoSummary -or $Quiet) { return }
  Write-StorageSummary -Summary $Audit.Summary -Findings $Audit.Findings -Data $Audit.Data -ShowDiskTable ($null -eq $Audit.Config -or $Audit.Config.Output.ShowDiskTable)
}

$audit = Invoke-StorageAudit -JsonPath $ConfigJsonPath -CommonPath $ConfigPath -Mode $Mode
Publish-StorageAudit -Audit $audit -ExportPath $ExportPath -NoSummary ([bool]$NoConsole) -Quiet ([bool]$Quiet)

# V2 output contract
$resultToken = Get-OpenFindingResultToken -Findings $audit.Findings -Strict:$Strict -Failed:$audit.Blocked
$v2Result = Get-V2ResultObject -ScriptName '35-Storage-Reliability-Audit.ps1' -Mode $Mode -Result $resultToken -Findings $audit.Findings -Summary $audit.Summary -Metadata @{ Disks = $audit.Data.Disks; Reliability = $audit.Data.Reliability; Config = $audit.Config }
Write-ResultObject -ResultObject $v2Result -OutputFormat $OutputFormat -OutputPath $OutputPath
if ($PassThru) { $v2Result }
exit (Get-V2ExitCode -Result $resultToken)
