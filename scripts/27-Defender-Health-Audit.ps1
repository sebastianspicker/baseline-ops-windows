#requires -version 5.1
<#
.SYNOPSIS
Create a Microsoft Defender health report (status, signatures, RTP, tamper protection, scan age).

.DESCRIPTION
Pipeline output is structured objects only (safe for Export-Csv / ConvertTo-Json / filtering).
All console formatting is written via Write-UiLine / Write-Information only.
Primary data source is Get-MpComputerStatus. If it cannot be read, the result is FAIL.
Tamper protection is checked via IsTamperProtected when present.
This script only audits. -Mode Remediate changes nothing and adds the finding DEF-ModeDowngradeToAudit.

.PARAMETER ExportPath
Optional explicit destination for exporting the Summary to CSV. JSON ExportPath is ignored.

.PARAMETER SettingsJsonPath
Optional. Path to JSON configuration with WarnSignatureAgeDays, WarnQuickScanAgeDays, WarnFullScanAgeDays.
A file that is given but cannot be used (missing, empty, invalid, wrong type) gives the result FAIL.
-ConfigPath means the same file; naming two different files gives FAIL.

.PARAMETER WarnSignatureAgeDays
Warning threshold for AntivirusSignatureAge (days).

.PARAMETER WarnQuickScanAgeDays
Warning threshold for QuickScanAge (days).

.PARAMETER WarnFullScanAgeDays
Warning threshold for FullScanAge (days).

.PARAMETER SkipAdminCheck
Skip the admin check (useful in some automation contexts). JSON SkipAdminCheck is ignored.

.PARAMETER NoConsoleSummary
Do not print the console summary.

.PARAMETER PassThru
Return the structured result object to the pipeline.


.PARAMETER Mode
  'Audit' or 'Remediate'. This script only audits.

.PARAMETER ConfigPath
  Same as -SettingsJsonPath.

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
If -PassThru is used: PSCustomObject with Summary, Findings, EffectiveConfig.
Otherwise: no pipeline output (console summary only).
.EXAMPLE
  .\27-Defender-Health-Audit.ps1

#>


[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
  [Parameter(Mandatory = $false)]
  [ValidateNotNullOrEmpty()]
  [string]$ExportPath,

  [Parameter(Mandatory = $false)]
  [ValidateNotNullOrEmpty()]
  [string]$SettingsJsonPath,

  [Parameter(Mandatory = $false)]
  [ValidateRange(0, 3650)]
  [int]$WarnSignatureAgeDays = 3,

  [Parameter(Mandatory = $false)]
  [ValidateRange(0, 3650)]
  [int]$WarnQuickScanAgeDays = 14,

  [Parameter(Mandatory = $false)]
  [ValidateRange(0, 3650)]
  [int]$WarnFullScanAgeDays  = 30,

  [Parameter(Mandatory = $false)]
  [switch]$SkipAdminCheck,

  [Parameter(Mandatory = $false)]
  [switch]$NoConsoleSummary,

  [Parameter(Mandatory = $false)]
  [switch]$PassThru

,
  [ValidateSet('Audit','Remediate')][string]$Mode = 'Audit',
  [string]$ConfigPath,
  [ValidateSet('Console','Json','Csv','None')][string]$OutputFormat = 'Console',
  [string]$OutputPath,
  [switch]$Strict,
  [switch]$Quiet,
  [switch]$NoColor
)

. (Join-Path $PSScriptRoot '_lib/Bootstrap.ps1')
function Initialize-Capability27Runtime {
  param($EntryBoundParameters)
  $RunState = @{

  }
Import-Module (Join-Path $script:LibPath 'Output.psm1') -Force
Import-Module (Join-Path $script:LibPath 'Common.psm1') -Force -DisableNameChecking
Import-Module (Join-Path $script:LibPath 'Console.psm1') -Force
Import-Module (Join-Path $script:LibPath 'Results.psm1') -Force
Import-Module (Join-Path $script:LibPath 'External.psm1') -Force -DisableNameChecking
Import-Module (Join-Path $script:LibPath 'Validation.psm1') -Force
Import-Module (Join-Path $script:LibPath 'JsonCatalog.psm1') -Force
Import-Module (Join-Path $script:LibPath Serialization.psm1) -Force


Set-StrictMode -Version Latest
$script:__V2Context = Initialize-V2Context -ScriptName '27-Defender-Health-Audit.ps1' -BoundParameters $EntryBoundParameters `
  -Values @{ Mode = $Mode; ConfigPath = $ConfigPath; OutputFormat = $OutputFormat; OutputPath = $OutputPath; PassThru = $PassThru; Strict = $Strict; Quiet = $Quiet; NoColor = $NoColor; DeriveRemediate = $false }
if ($script:__V2Context.Quiet) { $InformationPreference = 'SilentlyContinue'; $VerbosePreference = 'SilentlyContinue' }
$script:NoColor = [bool]$script:__V2Context.NoColor
$ErrorActionPreference = 'Stop'

$RunState.isWindowsHost = ($env:OS -eq 'Windows_NT')
  $script:RunState = $RunState
}

. Initialize-Capability27Runtime -EntryBoundParameters $PSBoundParameters
function Get-Capability27UnsupportedState {
  param([hashtable]$RunState)
$summary = [pscustomobject]@{
  ComputerName = $env:COMPUTERNAME
  Timestamp    = Get-Date
  Mode         = $Mode
  Supported    = $false
  Notes        = @('Skipped: this script is only supported on Windows hosts.')
}
$RunState.unsupportedResult = if ($Strict) { 'FAIL' } else { 'WARN' }
$RunState.result = Get-V2ResultObject -ScriptName '27-Defender-Health-Audit.ps1' -Mode $Mode -Result $RunState.unsupportedResult -Findings @() -Summary $summary -Metadata @{ UnsupportedHost = $true }
  [pscustomobject]@{ Result = $RunState.result; Token = $RunState.unsupportedResult }
}
function Set-Capability27UnsupportedState {
  param([hashtable]$RunState)
  $unsupportedState = Get-Capability27UnsupportedState -RunState $RunState
  $RunState.result = $unsupportedState.Result
  $RunState.unsupportedResult = $unsupportedState.Token
}
if (-not $RunState.isWindowsHost) {
  . Set-Capability27UnsupportedState -RunState $RunState
  Write-ResultObject -ResultObject $RunState.result -OutputFormat $OutputFormat -OutputPath $OutputPath
  if ($PassThru) { $RunState.result }
  exit (Get-V2ExitCode -Result $RunState.unsupportedResult)
}


function Get-DefaultConfig {
  param(
    [int]$WarnSignatureAgeDays,
    [int]$WarnQuickScanAgeDays,
    [int]$WarnFullScanAgeDays,
    [bool]$SkipAdminCheck,
    [string]$ExportPath,
    [string]$SettingsJsonPath
  )

  [pscustomobject]@{
    WarnSignatureAgeDays = $WarnSignatureAgeDays
    WarnQuickScanAgeDays = $WarnQuickScanAgeDays
    WarnFullScanAgeDays  = $WarnFullScanAgeDays
    SkipAdminCheck       = $SkipAdminCheck
    ExportPath           = $ExportPath
    SettingsJsonPath     = $SettingsJsonPath

    LoadedFromJson       = $false
    JsonLoadError        = $null
    JsonPathExists       = $false
  }
}

function Set-DefenderThresholds {
  param([Parameter(Mandatory)]$Config, [AllowNull()]$Overlay)

  foreach ($name in 'WarnSignatureAgeDays', 'WarnQuickScanAgeDays', 'WarnFullScanAgeDays') {
    $value = Get-OptionalProperty -Object $Overlay -Name $name
    if ($null -eq $value) { continue }
    $isNumber = $value -is [int] -or $value -is [long]
    if (-not $isNumber -or $value -lt 0 -or $value -gt 3650) { throw "$name must be a whole number from 0 to 3650." }
    $Config.$name = [int]$value
  }
}

# Configuration data must not choose the export destination or bypass the admin check.
function Write-DefenderIgnoredSetting {
  param([Parameter(Mandatory)]$Config, [AllowNull()]$Overlay)

  $null = Resolve-OperatorControlledOutputPath -ExplicitPath $null -DefaultPath $Config.ExportPath `
    -ConfiguredPath (Get-OptionalProperty -Object $Overlay -Name 'ExportPath') -SettingName 'ExportPath'
  if ([bool](Get-OptionalProperty -Object $Overlay -Name 'SkipAdminCheck' -Default $false) -and -not $Config.SkipAdminCheck) {
    Write-Warning 'Ignoring config SkipAdminCheck; pass -SkipAdminCheck explicitly to skip the admin check.'
  }
}

function Import-DefenderSettings {
  param(
    [Parameter(Mandatory)][pscustomobject]$Config,
    [Parameter(Mandatory)][AllowEmptyString()][string]$Path,
    [AllowNull()][AllowEmptyString()][string]$CommonPath
  )

  if ($Path -and $CommonPath -and $Path -ne $CommonPath) { throw '-SettingsJsonPath and -ConfigPath name different files.' }
  if (-not $Path) { $Path = $CommonPath }
  $Config.SettingsJsonPath = $Path
  if ([string]::IsNullOrWhiteSpace($Path)) { return }

  $Config.JsonPathExists = (Test-Path -LiteralPath $Path)
  $json = Read-RequiredJsonFile -Path $Path -Label 'Settings file'
  $overlay = Get-OptionalProperty -Object $json -Name 'Config' -Default $json
  Set-DefenderThresholds -Config $Config -Overlay $overlay
  Write-DefenderIgnoredSetting -Config $Config -Overlay $overlay
  $Config.LoadedFromJson = $true
}

# Command-line values win over the settings file.
function Set-DefenderBoundThresholds {
  param([Parameter(Mandatory)]$Config, [Parameter(Mandatory)][System.Collections.IDictionary]$Bound)

  foreach ($name in 'WarnSignatureAgeDays', 'WarnQuickScanAgeDays', 'WarnFullScanAgeDays') {
    if ($Bound.ContainsKey($name)) { $Config.$name = $Bound[$name] }
  }
}

function Normalize-UInt32Age {
  param($Value)

  if ($null -eq $Value) { return $null }
  try { return [uint32]$Value } catch { return $null }
}

function Get-ScanAgeLabel {
  param([Nullable[UInt32]]$Age)

  if ($null -eq $Age) { return 'n/a' }
  if ($Age -eq [uint32]::MaxValue) { return 'never' }
  return [string]$Age
}

function Get-HighestSeverity {
  param([System.Collections.Generic.List[object]]$Findings)

  if (($null -eq $Findings) -or ($Findings.Count -eq 0)) { return 'None' }

  $ranks = $Findings | ForEach-Object { Get-SeverityRank -Severity $_.Severity }
  $max = ($ranks | Measure-Object -Maximum).Maximum
  $labels = @('Info', 'Low', 'Medium', 'High', 'Critical')
  if ($max -lt 0 -or $max -ge $labels.Count) { return 'Unknown' }
  return $labels[[int]$max]
}

# Returns $null and records a finding when Defender cannot be queried (stopped, removed or refused).
function Get-DefenderStatus {
  param([Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[object]]$Findings)

  try {
    $null = Ensure-Cmdlet -Name 'Get-MpComputerStatus'
    $status = Get-MpComputerStatus -ErrorAction Stop
    if ($null -eq $status) { throw 'Get-MpComputerStatus returned nothing.' }
    return $status
  } catch {
    Add-Finding -FindingList $Findings -Code 'DEF-StatusUnavailable' -Severity 'High' -Message ("Defender status could not be checked: {0}" -f $_.Exception.Message)
    return $null
  }
}

function Add-DefenderProtectionFindings {
  param([Parameter(Mandatory)]$Status, [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[object]]$Findings)

  $required = @(
    @('AMServiceEnabled', 'DEF-AMServiceDisabled', 'Defender AM Service is not enabled.'),
    @('AntivirusEnabled', 'DEF-AntivirusDisabled', 'AntivirusEnabled=False.'),
    @('RealTimeProtectionEnabled', 'DEF-RTP-Disabled', 'RealTimeProtectionEnabled=False.')
  )
  foreach ($check in $required) {
    if ((Get-OptionalProperty -Object $Status -Name $check[0]) -ne $true) {
      Add-Finding -FindingList $Findings -Code $check[1] -Severity 'High' -Message $check[2]
    }
  }
  if ((Get-OptionalProperty -Object $Status -Name 'DefenderSignaturesOutOfDate') -eq $true) {
    Add-Finding -FindingList $Findings -Code 'DEF-SignaturesOutOfDate' -Severity 'Medium' -Message 'DefenderSignaturesOutOfDate=True.'
  }
  Add-DefenderStateFindings -Status $Status -Findings $Findings
}

function Add-DefenderStateFindings {
  param([Parameter(Mandatory)]$Status, [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[object]]$Findings)

  if ((Get-OptionalProperty -Object $Status -Name 'IsTamperProtected' -Default $true) -ne $true) {
    Add-Finding -FindingList $Findings -Code 'DEF-TamperProtectionOff' -Severity 'Medium' -Message 'IsTamperProtected=False (tamper protection appears off/unprotected).'
  }
  $runningMode = [string](Get-OptionalProperty -Object $Status -Name 'AMRunningMode')
  if ($runningMode -and $runningMode -ne 'Normal') {
    Add-Finding -FindingList $Findings -Code 'DEF-RunningModeNotNormal' -Severity 'Medium' -Message ("AMRunningMode='{0}': Defender is not the active protection." -f $runningMode)
  }
}

function Add-DefenderAgeFindings {
  param([Parameter(Mandatory)]$Status, [Parameter(Mandatory)]$Config, [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[object]]$Findings)

  $signatureAge = Get-OptionalProperty -Object $Status -Name 'AntivirusSignatureAge'
  if ($null -ne $signatureAge -and $signatureAge -ge $Config.WarnSignatureAgeDays) {
    Add-Finding -FindingList $Findings -Code 'DEF-SignatureAgeHigh' -Severity 'Medium' -Message ("AntivirusSignatureAge={0} days (threshold {1})." -f $signatureAge, $Config.WarnSignatureAgeDays)
  }
  Add-DefenderScanFinding -Age (Normalize-UInt32Age (Get-OptionalProperty -Object $Status -Name 'QuickScanAge')) -Kind 'Quick' `
    -Threshold $Config.WarnQuickScanAgeDays -NeverSeverity 'Low' -Findings $Findings
  Add-DefenderScanFinding -Age (Normalize-UInt32Age (Get-OptionalProperty -Object $Status -Name 'FullScanAge')) -Kind 'Full' `
    -Threshold $Config.WarnFullScanAgeDays -NeverSeverity 'Info' -Findings $Findings
}

function Add-DefenderScanFinding {
  param(
    [Nullable[UInt32]]$Age,
    [Parameter(Mandatory)][string]$Kind,
    [Parameter(Mandatory)][int]$Threshold,
    [Parameter(Mandatory)][string]$NeverSeverity,
    [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[object]]$Findings
  )

  if ($null -eq $Age) { return }
  if ($Age -eq [uint32]::MaxValue) {
    Add-Finding -FindingList $Findings -Code "DEF-${Kind}ScanNever" -Severity $NeverSeverity -Message "${Kind}ScanAge indicates `"never ran`" (max uint32)."
  } elseif ($Age -ge $Threshold) {
    Add-Finding -FindingList $Findings -Code "DEF-${Kind}ScanOld" -Severity 'Low' -Message ("{0}ScanAge={1} days (threshold {2})." -f $Kind, $Age, $Threshold)
  }
}

# CSV-friendly; every value is $null when Defender could not be queried.
function Get-DefenderSummary {
  param([AllowNull()]$Status, [Parameter(Mandatory)][int]$FindingsCount)

  $summary = [ordered]@{ ComputerName = $env:COMPUTERNAME }
  foreach ($name in 'AMRunningMode', 'AMServiceEnabled', 'AntivirusEnabled', 'AntispywareEnabled', 'BehaviorMonitorEnabled',
    'RealTimeProtectionEnabled', 'DefenderSignaturesOutOfDate', 'AntivirusSignatureAge', 'AntivirusSignatureLastUpdated',
    'QuickScanAge', 'FullScanAge', 'IsTamperProtected', 'RebootRequired') {
    $summary[$name] = Get-OptionalProperty -Object $Status -Name $name
  }
  $summary.FindingsCount = $FindingsCount
  $summary.Timestamp = (Get-Date)
  return [pscustomobject]$summary
}

function Get-DefenderConfigSource {
  param([Parameter(Mandatory)]$Config)

  if ($Config.LoadedFromJson) { return 'JSON: ' + $Config.SettingsJsonPath }
  if ($Config.JsonLoadError) { return 'Unusable: ' + $Config.JsonLoadError }
  return 'Defaults'
}

function Write-DefenderSummary {
  param([Parameter(Mandatory)]$Summary, [Parameter(Mandatory)]$Config, [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[object]]$Findings)

  $customFields = [ordered]@{
    'AMRunning'  = [string]$Summary.AMRunningMode
    'AMService'  = [string]$Summary.AMServiceEnabled
    'Antivirus'  = [string]$Summary.AntivirusEnabled
    'RTP'        = [string]$Summary.RealTimeProtectionEnabled
    'SigsStale'  = [string]$Summary.DefenderSignaturesOutOfDate
    'SigAge'     = [string]$Summary.AntivirusSignatureAge
    'QuickScan'  = ("{0} (warn >= {1})" -f (Get-ScanAgeLabel (Normalize-UInt32Age $Summary.QuickScanAge)), $Config.WarnQuickScanAgeDays)
    'FullScan'   = ("{0} (warn >= {1})" -f (Get-ScanAgeLabel (Normalize-UInt32Age $Summary.FullScanAge)), $Config.WarnFullScanAgeDays)
    'Tamper'     = [string]$Summary.IsTamperProtected
    'Severity'   = Get-HighestSeverity -Findings $Findings
    'Config'     = Get-DefenderConfigSource -Config $Config
  }
  Write-ConsoleSummary -Summary $Summary -Findings (ConvertTo-ArrayList -InputObject $Findings) `
    -Title 'Microsoft Defender Health Audit' -CustomFields $customFields
}

# Returns $false and records a finding when the settings file cannot be used.
function Initialize-DefenderConfig {
  param([Parameter(Mandatory)]$Config, [Parameter(Mandatory)][System.Collections.IDictionary]$Bound, [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[object]]$Findings)

  if ([string]$Bound['Mode'] -eq 'Remediate') {
    Add-Finding -FindingList $Findings -Code 'DEF-ModeDowngradeToAudit' -Severity 'Medium' -Message 'Remediate mode is not supported by this script; nothing was changed.'
  }
  $usable = $true
  try {
    Import-DefenderSettings -Config $Config -Path ([string]$Bound['SettingsJsonPath']) -CommonPath ([string]$Bound['ConfigPath'])
  } catch {
    $usable = $false
    $Config.JsonLoadError = $_.Exception.Message
    Add-Finding -FindingList $Findings -Code 'DEF-ConfigUnusable' -Severity 'High' -Message $_.Exception.Message
  }
  Set-DefenderBoundThresholds -Config $Config -Bound $Bound
  return $usable
}

function Invoke-DefenderHealthAudit {
  param(
    [Parameter(Mandatory)]$Config,
    [Parameter(Mandatory)][System.Collections.IDictionary]$Bound,
    [Parameter(Mandatory)][string]$Mode,
    [switch]$Strict,
    [switch]$ShowSummary
  )

  $findings = Get-FindingsList
  $configUsable = Initialize-DefenderConfig -Config $Config -Bound $Bound -Findings $findings

  if (-not $Config.SkipAdminCheck -and -not (Test-IsAdmin)) {
    $msg = 'Administrative rights required. Use -SkipAdminCheck if your environment allows it.'
    Write-Warning $msg
    return Get-V2ResultObject -ScriptName '27-Defender-Health-Audit.ps1' -Mode $Mode -Result 'FAIL' -Findings @() -Summary @{ Error = $msg } -Metadata @{}
  }

  $status = Get-DefenderStatus -Findings $findings
  if ($status) {
    Add-DefenderProtectionFindings -Status $status -Findings $findings
    Add-DefenderAgeFindings -Status $status -Config $Config -Findings $findings
  }
  $summary = Get-DefenderSummary -Status $status -FindingsCount $findings.Count
  if ($Config.ExportPath) { Invoke-ReportExport -FindingList $findings -Summary $summary -Export { Save-Csv -InputObject $summary -Path $Config.ExportPath } }
  if ($ShowSummary) { Write-DefenderSummary -Summary $summary -Config $Config -Findings $findings }

  # V2 output contract
  $resultToken = Get-OpenFindingResultToken -Findings $findings -Strict:$Strict -Failed:(-not $configUsable -or -not $status)
  return Get-V2ResultObject -ScriptName '27-Defender-Health-Audit.ps1' -Mode $Mode -Result $resultToken -Findings (ConvertTo-ObjectArray -InputObject $findings) -Summary $summary -Metadata @{ EffectiveConfig = $Config }
}

$effective = Get-DefaultConfig -WarnSignatureAgeDays $WarnSignatureAgeDays -WarnQuickScanAgeDays $WarnQuickScanAgeDays `
  -WarnFullScanAgeDays $WarnFullScanAgeDays -SkipAdminCheck ([bool]$SkipAdminCheck) -ExportPath $ExportPath -SettingsJsonPath $SettingsJsonPath
$v2Result = Invoke-DefenderHealthAudit -Config $effective -Bound $PSBoundParameters -Mode $Mode -Strict:$Strict -ShowSummary:(-not ($NoConsoleSummary -or $Quiet))
Write-ResultObject -ResultObject $v2Result -OutputFormat $OutputFormat -OutputPath $OutputPath
if ($PassThru) { $v2Result }
$resultToken = $v2Result.Result
exit (Get-V2ExitCode -Result $resultToken)
