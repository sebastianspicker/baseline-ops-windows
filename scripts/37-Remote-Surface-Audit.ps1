#requires -version 5.1
<#
.SYNOPSIS
Audits common remote administration surfaces on Windows: WinRM, SSH, RDP, SMB.

.DESCRIPTION
Audit-only (no remediation). Safe for support bundles/collections.
The Group Policy value for RDP wins over the local one. A query that fails is reported as a finding.

Target design:
- Pipeline output: structured objects only (Export-Csv / ConvertTo-Json / Where-Object).
- Console output: formatted and colorized using Write-UiLine only (host stream).

.PARAMETER ExportPath
Optional base path for CSV export. Creates *_summary.csv, *_surfaces.csv, *_findings.csv.

.PARAMETER ConfigPath
Optional JSON config path supplied with $ConfigPath. Without a path the defaults apply. A file that is given
but cannot be used fails the run.

.PARAMETER NoConsoleSummary
Suppress console summary output.


.PARAMETER Mode
  This script only audits. 'Remediate' changes nothing and adds a finding.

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
A single PSCustomObject:
@{ Summary = <pscustomobject>; Surfaces = <pscustomobject>; Findings = <object[]> }
.EXAMPLE
  .\37-Remote-Surface-Audit.ps1

#>


[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
  [string]$ExportPath,
  [string]$ConfigPath,
  [switch]$NoConsoleSummary,
  [ValidateSet('Audit','Remediate')][string]$Mode = 'Audit',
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
$script:__V2Context = Initialize-V2Context -ScriptName '37-Remote-Surface-Audit.ps1' -BoundParameters $PSBoundParameters `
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
  $result = Get-V2ResultObject -ScriptName '37-Remote-Surface-Audit.ps1' -Mode $Mode -Result $unsupportedResult -Findings @() -Summary $summary -Metadata @{ UnsupportedHost = $true }
  Write-ResultObject -ResultObject $result -OutputFormat $OutputFormat -OutputPath $OutputPath
  if ($PassThru) { $result }
  exit (Get-V2ExitCode -Result $unsupportedResult)
}

# -------------------------
# Defaults + config loading
# -------------------------

function Get-DefaultConfig {
  [pscustomobject]@{
    Findings = [pscustomobject]@{
      WinRMServiceNotRunningSeverity = 'Info'
      WinRMRunningSeverity           = 'Info'
      WinRMListenerPresentSeverity   = 'Info'

      OpenSSHCapabilitySeverity      = 'Info'
      SSHDRunningSeverity            = 'Info'
      SSHDNotRunningSeverity         = 'Info'

      RDPEnabledSeverity             = 'Low'
      RDPDisabledSeverity            = 'Info'
      RDPUnknownSeverity             = 'Medium'

      SMBServerCfgSeverity           = 'Info'
      SMBClientCfgSeverity           = 'Info'
    }

    Console = [pscustomobject]@{
      ShowTopFindings = 10
      ShowSurfaces    = $true
    }
  }
}

function Merge-SeverityConfig {
  param($Defaults, $Source)
  foreach ($name in @($Defaults.PSObject.Properties | ForEach-Object { $_.Name })) {
    $value = Get-OptionalProperty -Object $Source -Name $name -Default $Defaults.$name
    if ($value -notin 'Info', 'Low', 'Medium', 'High') { throw "Configuration file cannot be used: Findings.$name must be Info, Low, Medium or High." }
    $Defaults.$name = [string]$value
  }
}

function Merge-ConsoleConfig {
  param($Defaults, $Source)
  $top = Get-OptionalProperty -Object $Source -Name 'ShowTopFindings' -Default $Defaults.ShowTopFindings
  $show = Get-OptionalProperty -Object $Source -Name 'ShowSurfaces' -Default $Defaults.ShowSurfaces
  if (-not ($top -is [int] -or $top -is [long]) -or $show -isnot [bool]) { throw 'Configuration file cannot be used: Console has a value of the wrong type.' }
  $Defaults.ShowTopFindings = [int][math]::Max(0, [math]::Min(50, $top))
  $Defaults.ShowSurfaces = $show
}

function Get-ConfigSection {
  param($Config, [string]$Name)
  $section = Get-OptionalProperty -Object $Config -Name $Name
  if ($null -ne $section -and $section -isnot [System.Management.Automation.PSCustomObject]) { throw "Configuration file cannot be used: $Name must be a JSON object." }
  return $section
}

function Read-AuditConfig {
  param([string]$Path)
  $config = Get-DefaultConfig
  $user = Read-RequiredJsonFile -Path $Path
  Merge-SeverityConfig -Defaults $config.Findings -Source (Get-ConfigSection -Config $user -Name 'Findings')
  Merge-ConsoleConfig -Defaults $config.Console -Source (Get-ConfigSection -Config $user -Name 'Console')
  return $config
}

# -------------------------
# Services, WinRM, SSH
# -------------------------

# Returns the status, 'Missing' for a service that is not installed, or $null when the query failed.
function Get-RemoteServiceStatus {
  param($Findings, [string]$Name)
  try {
    return [string](Get-Service -Name $Name -ErrorAction Stop).Status
  } catch {
    if ($_.FullyQualifiedErrorId -like 'NoServiceFoundForGivenName*') { return 'Missing' }
    Add-Finding -FindingList $Findings -Code 'REMOTE-ServiceQueryFailed' -Severity 'Medium' -Message ("The {0} service could not be checked: {1}" -f $Name, $_.Exception.Message)
    return $null
  }
}

function Test-WinRmService {
  param($Findings, $Severity, $Surfaces)
  $status = Get-RemoteServiceStatus -Findings $Findings -Name 'WinRM'
  if ($status -eq 'Missing') {
    Add-Finding -FindingList $Findings -Code 'REMOTE-WinRMServiceMissing' -Severity 'Info' -Message 'WinRM service not found (edition/component/hardening).'
  } elseif ($status -eq 'Running') {
    Add-Finding -FindingList $Findings -Code 'REMOTE-WinRMRunning' -Severity $Severity.WinRMRunningSeverity -Message 'WinRM service is running.'
    $Surfaces.WinRM_ServiceStatus = $status
  } elseif ($status) {
    Add-Finding -FindingList $Findings -Code 'REMOTE-WinRMNotRunning' -Severity $Severity.WinRMServiceNotRunningSeverity -Message ("WinRM service is {0}." -f $status)
    $Surfaces.WinRM_ServiceStatus = $status
  }
}

function Get-WinRmFailureReason {
  param($Evidence)
  if ($null -eq $Evidence) { return 'command did not start' }
  if ($Evidence.TimedOut) { return 'command timed out' }
  if ($Evidence.OutputTruncated -or $Evidence.StderrTruncated) { return 'command output was truncated' }
  if (-not $Evidence.Success) { return "command exited with code $($Evidence.ExitCode)" }
  return $null
}

function Test-WinRmListener {
  param($Findings, $Severity, $Surfaces)
  # A stopped service serves no listener, and winrm cannot list one then.
  if ($Surfaces.WinRM_ServiceStatus -eq 'Stopped') { return }
  $evidence = Invoke-WinrmCommand -Arguments @('enumerate','winrm/config/listener') -CaptureOutput -Quiet -TimeoutSeconds 30 -MaxOutputBytes 262144
  $reason = Get-WinRmFailureReason -Evidence $evidence
  if ($reason) {
    $data = if ($null -ne $evidence) { [string]$evidence.Output } else { '' }
    Add-Finding -FindingList $Findings -Code 'REMOTE-WinRMListenerEvidenceIncomplete' -Severity 'Medium' -Message ("WinRM listener evidence is incomplete: {0}." -f $reason) -Extra @{ Data = $data }
    return
  }
  $Surfaces.WinRM_ListenerEvidenceComplete = $true
  $Surfaces.WinRM_ListenersRaw = ([string]$evidence.Stdout).Trim()
  if ($Surfaces.WinRM_ListenersRaw) {
    Add-Finding -FindingList $Findings -Code 'REMOTE-WinRMListenerPresent' -Severity $Severity.WinRMListenerPresentSeverity -Message 'WinRM listener configuration is present/readable.'
  }
}

function Test-OpenSshCapability {
  param($Findings, $Severity, $Surfaces)
  if (-not (Get-Command -Name Get-WindowsCapability -ErrorAction SilentlyContinue)) { return }
  try {
    $capability = Get-WindowsCapability -Online -Name 'OpenSSH.Server*' -ErrorAction Stop | Select-Object -First 1
  } catch {
    Add-Finding -FindingList $Findings -Code 'REMOTE-OpenSSHCapabilityQueryFailed' -Severity 'Medium' -Message ("OpenSSH.Server capability could not be checked: {0}" -f $_.Exception.Message)
    return
  }
  if (-not $capability) { return }
  $Surfaces.OpenSSH_ServerCapabilityState = [string]$capability.State
  Add-Finding -FindingList $Findings -Code 'REMOTE-OpenSSHCapability' -Severity $Severity.OpenSSHCapabilitySeverity -Message ("OpenSSH.Server capability state: {0}" -f $capability.State)
}

function Test-SshdService {
  param($Findings, $Severity, $Surfaces)
  $status = Get-RemoteServiceStatus -Findings $Findings -Name 'sshd'
  if (-not $status -or $status -eq 'Missing') { return }
  $Surfaces.SSHD_ServiceStatus = $status
  if ($status -eq 'Running') {
    Add-Finding -FindingList $Findings -Code 'REMOTE-SSHDRunning' -Severity $Severity.SSHDRunningSeverity -Message 'sshd service is running.'
  } else {
    Add-Finding -FindingList $Findings -Code 'REMOTE-SSHDNotRunning' -Severity $Severity.SSHDNotRunningSeverity -Message ("sshd service is {0}." -f $status)
  }
}

# -------------------------
# RDP
# -------------------------

# $null when the key or value is absent or not a DWORD, which Windows ignores; throws when the registry cannot be read.
function Get-RdpDenyValue {
  param([string]$Key)
  if (-not (Test-Path -LiteralPath $Key -ErrorAction Stop)) { return $null }
  $item = Get-ItemProperty -LiteralPath $Key -ErrorAction Stop
  $value = Get-OptionalProperty -Object $item -Name 'fDenyTSConnections'
  if ($value -is [int]) { return $value }
  return $null
}

function Get-RdpSetting {
  $value = Get-RdpDenyValue -Key 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
  if ($null -ne $value) { return [pscustomobject]@{ Value = $value; Source = 'Group Policy' } }
  $value = Get-RdpDenyValue -Key 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
  return [pscustomobject]@{ Value = $value; Source = 'local setting' }
}

function Test-RdpSurface {
  param($Findings, $Severity, $Surfaces)
  $reason = 'fDenyTSConnections is not set'
  try {
    $setting = Get-RdpSetting
  } catch {
    $setting = [pscustomobject]@{ Value = $null; Source = $null }
    $reason = $_.Exception.Message
  }
  if ($null -eq $setting.Value) {
    # An unknown state is never a good one, whatever the config says.
    $level = if ($Severity.RDPUnknownSeverity -eq 'Info') { 'Medium' } else { $Severity.RDPUnknownSeverity }
    Add-Finding -FindingList $Findings -Code 'REMOTE-RDPUnknown' -Severity $level -Message ("RDP status could not be determined: {0}." -f $reason)
    return
  }
  $Surfaces.RDP_fDenyTSConnections = $setting.Value
  $Surfaces.RDP_Enabled = ($setting.Value -eq 0)
  if ($Surfaces.RDP_Enabled) {
    Add-Finding -FindingList $Findings -Code 'REMOTE-RDPEnabled' -Severity $Severity.RDPEnabledSeverity -Message ("RDP is enabled (fDenyTSConnections={0}, {1})." -f $setting.Value, $setting.Source)
  } else {
    Add-Finding -FindingList $Findings -Code 'REMOTE-RDPDisabled' -Severity $Severity.RDPDisabledSeverity -Message ("RDP is disabled (fDenyTSConnections={0}, {1})." -f $setting.Value, $setting.Source)
  }
}

# -------------------------
# SMB
# -------------------------

function Test-SmbServerSurface {
  param($Findings, $Severity, $Surfaces)
  try {
    $config = Get-SmbServerConfiguration -ErrorAction Stop
  } catch {
    Add-Finding -FindingList $Findings -Code 'REMOTE-SMBServerQueryFailed' -Severity 'Medium' -Message ("SMB server configuration could not be checked: {0}" -f $_.Exception.Message)
    return
  }
  $Surfaces.SMB_ServerEncryptData = Get-OptionalProperty -Object $config -Name 'EncryptData'
  $Surfaces.SMB_ServerRejectUnencryptedAccess = Get-OptionalProperty -Object $config -Name 'RejectUnencryptedAccess'
  Add-Finding -FindingList $Findings -Code 'REMOTE-SMBServerCfg' -Severity $Severity.SMBServerCfgSeverity -Message ("SMB server: EncryptData={0}, RejectUnencryptedAccess={1}" -f $Surfaces.SMB_ServerEncryptData, $Surfaces.SMB_ServerRejectUnencryptedAccess)
}

function Test-SmbClientSurface {
  param($Findings, $Severity, $Surfaces)
  try {
    $config = Get-SmbClientConfiguration -ErrorAction Stop
  } catch {
    Add-Finding -FindingList $Findings -Code 'REMOTE-SMBClientQueryFailed' -Severity 'Medium' -Message ("SMB client configuration could not be checked: {0}" -f $_.Exception.Message)
    return
  }
  # The property exists from Windows 11 24H2 and Server 2025 on.
  $Surfaces.SMB_ClientRequireEncryption = Get-OptionalProperty -Object $config -Name 'RequireEncryption'
  $text = if ($null -eq $Surfaces.SMB_ClientRequireEncryption) { 'not available on this Windows version' } else { $Surfaces.SMB_ClientRequireEncryption }
  Add-Finding -FindingList $Findings -Code 'REMOTE-SMBClientCfg' -Severity $Severity.SMBClientCfgSeverity -Message ("SMB client: RequireEncryption={0}" -f $text)
}

# -------------------------
# Output
# -------------------------

function Export-SurfaceReport {
  param([string]$ExportPath, $Summary, $Surfaces, [object[]]$Findings)
  $prefix = $ExportPath -replace '\.[^\\/.]*$', ''
  Save-Csv -InputObject @($Summary) -Path ($prefix + '_summary.csv')
  Save-Csv -InputObject @($Surfaces) -Path ($prefix + '_surfaces.csv')
  Save-Csv -InputObject $Findings -Path ($prefix + '_findings.csv')
}

function Write-SurfaceList {
  param($Surfaces)
  Write-Section "Surfaces"
  foreach ($p in $Surfaces.PSObject.Properties) {
    $val = $p.Value
    if ($null -eq $val) { $val = '<null>' }

    $color = [ConsoleColor]::Gray
    if ($val -is [bool]) {
      $color = if ($val) { [ConsoleColor]::Yellow } else { [ConsoleColor]::Green }
    }
    Write-UiLine ("{0,-30} {1}" -f ($p.Name + ':'), $val) $color
  }
}

function Write-TopFindings {
  param([object[]]$Findings, [int]$Maximum)
  if ($Maximum -le 0 -or $Findings.Count -eq 0) { return }
  Write-Section ("Top findings (max {0})" -f $Maximum)

  $top = $Findings |
    Sort-Object @{ Expression = { [int](Get-SeverityRank -Severity ([string]$_.Severity)) }; Descending = $true }, Code |
    Select-Object -First $Maximum

  foreach ($f in $top) {
    $color = Get-SeverityColor -Severity ([string]$f.Severity)
    Write-UiLine ("[{0}] {1} - {2}" -f $f.Severity, $f.Code, $f.Message) $color
  }
}

function Write-SurfaceSummary {
  param($Summary, $Surfaces, [object[]]$Findings, $Console)
  Write-Section "Remote Surface Audit"
  Write-UiLine ("Computer  : {0}" -f $Summary.ComputerName) ([ConsoleColor]::Gray)
  Write-UiLine ("Timestamp : {0}" -f $Summary.Timestamp) ([ConsoleColor]::Gray)
  Write-UiLine ("Findings  : {0}" -f $Summary.FindingsCount) $(if ($Summary.FindingsCount -gt 0) { [ConsoleColor]::Yellow } else { [ConsoleColor]::Green })

  Write-Section "Severity counts"
  foreach ($s in 'High', 'Medium', 'Low', 'Info') {
    $c = ($Findings | Where-Object { $_.Severity -eq $s } | Measure-Object).Count
    Write-UiLine ("{0,-6} : {1}" -f $s, $c) (Get-SeverityColor -Severity $s)
  }
  if ($Console.ShowSurfaces) { Write-SurfaceList -Surfaces $Surfaces }
  Write-TopFindings -Findings $Findings -Maximum $Console.ShowTopFindings
}

# -------------------------
# Main
# -------------------------

function Invoke-SurfaceChecks {
  param($Findings, $Severity, $Surfaces)
  Test-WinRmService -Findings $Findings -Severity $Severity -Surfaces $Surfaces
  Test-WinRmListener -Findings $Findings -Severity $Severity -Surfaces $Surfaces
  Test-OpenSshCapability -Findings $Findings -Severity $Severity -Surfaces $Surfaces
  Test-SshdService -Findings $Findings -Severity $Severity -Surfaces $Surfaces
  Test-RdpSurface -Findings $Findings -Severity $Severity -Surfaces $Surfaces
  Test-SmbServerSurface -Findings $Findings -Severity $Severity -Surfaces $Surfaces
  Test-SmbClientSurface -Findings $Findings -Severity $Severity -Surfaces $Surfaces
}

function New-SurfaceRecord {
  [pscustomobject]@{
    WinRM_ServiceStatus               = $null
    WinRM_ListenersRaw                = $null
    WinRM_ListenerEvidenceComplete    = $false
    OpenSSH_ServerCapabilityState     = $null
    SSHD_ServiceStatus                = $null
    RDP_fDenyTSConnections            = $null
    RDP_Enabled                       = $null
    SMB_ServerEncryptData             = $null
    SMB_ServerRejectUnencryptedAccess = $null
    SMB_ClientRequireEncryption       = $null
  }
}

function Invoke-SurfaceAudit {
  param([string]$ConfigPath, [string]$Mode)
  $findings = Get-FindingsList
  $config = $null
  try {
    $config = Read-AuditConfig -Path $ConfigPath
  } catch {
    Add-Finding -FindingList $findings -Code 'REMOTE-ConfigInvalid' -Severity 'High' -Message ("Nothing was checked. {0}" -f $_.Exception.Message)
  }
  if ($Mode -eq 'Remediate') {
    Add-Finding -FindingList $findings -Code 'REMOTE-ModeDowngradeToAudit' -Severity 'Medium' -Message 'Remediate mode is not supported by this script; running in audit behavior.'
  }
  $surfaces = New-SurfaceRecord
  if ($config) { Invoke-SurfaceChecks -Findings $findings -Severity $config.Findings -Surfaces $surfaces }
  $summary = [pscustomobject]@{
    ComputerName  = $env:COMPUTERNAME
    FindingsCount = $findings.Count
    Timestamp     = Get-Date
    ConfigPath    = if ([string]::IsNullOrWhiteSpace($ConfigPath)) { $null } else { $ConfigPath }
  }
  [pscustomobject]@{ Findings = $findings; Summary = $summary; Surfaces = $surfaces; Config = $config }
}

function Publish-SurfaceAudit {
  param($Audit, [string]$ExportPath, [bool]$NoSummary, [bool]$Quiet)
  if ($ExportPath) { Invoke-ReportExport -FindingList $Audit.Findings -Summary $Audit.Summary -Export { Export-SurfaceReport -ExportPath $ExportPath -Summary $Audit.Summary -Surfaces $Audit.Surfaces -Findings $Audit.Findings } }
  if ($NoSummary -or $Quiet) { return }
  $console = if ($Audit.Config) { $Audit.Config.Console } else { (Get-DefaultConfig).Console }
  Write-SurfaceSummary -Summary $Audit.Summary -Surfaces $Audit.Surfaces -Findings $Audit.Findings -Console $console
}

$audit = Invoke-SurfaceAudit -ConfigPath $ConfigPath -Mode $Mode
Publish-SurfaceAudit -Audit $audit -ExportPath $ExportPath -NoSummary ([bool]$NoConsoleSummary) -Quiet ([bool]$Quiet)

# V2 output contract
$resultToken = Get-OpenFindingResultToken -Findings $audit.Findings -Strict:$Strict -Failed:($null -eq $audit.Config)
$v2Result = Get-V2ResultObject -ScriptName '37-Remote-Surface-Audit.ps1' -Mode $Mode -Result $resultToken -Findings $audit.Findings -Summary $audit.Summary -Metadata @{ Surfaces = $audit.Surfaces }
Write-ResultObject -ResultObject $v2Result -OutputFormat $OutputFormat -OutputPath $OutputPath
if ($PassThru) { $v2Result }
exit (Get-V2ExitCode -Result $resultToken)
