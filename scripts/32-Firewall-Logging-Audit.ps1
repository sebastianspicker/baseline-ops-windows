#Requires -RunAsAdministrator
#requires -version 5.1
<#
.SYNOPSIS
Audit and optionally remediate Windows Defender Firewall logging settings per profile (Windows PowerShell 5.1).

.DESCRIPTION
Audits Domain/Private/Public firewall profile logging settings and produces findings.
Optionally remediates: LogFileName, LogMaxSizeKilobytes, LogBlocked (dropped), LogAllowed (allowed).
Optionally loads desired settings from JSON. Without a file the defaults apply. A file that is named but cannot be
used (missing, empty, invalid, unusable value), or an unusable parameter value, gives FAIL and changes nothing.

The audit reads the effective policy (ActiveStore, which includes Group Policy). Remediate writes the local policy,
reads every value back and reports FW-PolicyOverride when Group Policy overrides a local value.

Best-practice output model:
- Pipeline output: structured objects only (safe for Export-Csv / ConvertTo-Json / Where-Object).
- Console output: formatted summary via Write-UiLine (information stream in PS 5.1).

.PARAMETER Mode
Audit | Remediate

.PARAMETER SettingsJsonPath
Optional JSON path supplied with $SettingsJsonPath. -ConfigPath means the same file; naming two different files
gives FAIL. Expected keys (all optional): EnableDropped, EnableAllowed, LogFileName, LogMaxSizeKB

.PARAMETER EnableDropped
Override desired dropped logging. Values: true/false/1/0/yes/no/on/off.

.PARAMETER EnableAllowed
Override desired allowed logging. Values: true/false/1/0/yes/no/on/off.

.PARAMETER LogFileName
Override desired firewall log file path. In Remediate mode it must, after environment-variable expansion, be a local drive-rooted
absolute path (for example C:\...\pfirewall.log) ending in a file name, with no '..' segment, no UNC or device (\\?\, \\.\) form,
and no environment variable other than %SystemRoot% or %windir%;
otherwise FW-LogPathNotAllowed (High) is reported, no log directory is created, no profile LogFileName is changed, and the result is FAIL.
A settings file can only name a file in the Windows firewall log folder (%SystemRoot%\System32\LogFiles\Firewall); any other folder needs this parameter.

.PARAMETER LogMaxSizeKB
Override desired log max size KB (1..32767).

.PARAMETER ExportPath
Optional base path for CSV exports (writes _summary/_desired/_before/_after/_findings).

.PARAMETER FailOnHigh
If set, reports FAIL at the end when High findings exist.

.PARAMETER NoConsoleSummary
If set, do not print the console summary.


.PARAMETER ConfigPath
  Same as -SettingsJsonPath.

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
One PSCustomObject with:
Summary, Desired, Findings, ProfilesBefore, ProfilesAfter.
.EXAMPLE
  .\32-Firewall-Logging-Audit.ps1

#>


[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
  [ValidateSet('Audit','Remediate')]
  [string]$Mode = 'Audit',

  [string]$SettingsJsonPath,

  [object]$EnableDropped,
  [object]$EnableAllowed,

  [string]$LogFileName,
  [object]$LogMaxSizeKB,

  [string]$ExportPath,

  [switch]$FailOnHigh,

  [switch]$NoConsoleSummary

,
  [string]$ConfigPath,
  [ValidateSet('Console','Json','Csv','None')][string]$OutputFormat = 'Console',
  [string]$OutputPath,
  [switch]$PassThru,
  [switch]$Strict,
  [switch]$Quiet,
  [switch]$NoColor
)

. (Join-Path $PSScriptRoot '_lib/Bootstrap.ps1')
function Initialize-Capability32Runtime {
  param($EntryBoundParameters)
  $RunState = @{}
Import-Module (Join-Path $script:LibPath 'Output.psm1') -Force
Import-Module (Join-Path $script:LibPath 'Common.psm1') -Force -DisableNameChecking
Import-Module (Join-Path $script:LibPath 'Results.psm1') -Force
Import-Module (Join-Path $script:LibPath 'External.psm1') -Force -DisableNameChecking
Import-Module (Join-Path $script:LibPath 'Validation.psm1') -Force
Import-Module (Join-Path $script:LibPath 'JsonCatalog.psm1') -Force
Import-Module (Join-Path $script:LibPath 'Console.psm1') -Force
Import-Module (Join-Path $script:LibPath Serialization.psm1) -Force


Set-StrictMode -Version Latest
$script:__V2Context = Initialize-V2Context -ScriptName '32-Firewall-Logging-Audit.ps1' -BoundParameters $EntryBoundParameters `
  -Values @{ Mode = $Mode; ConfigPath = $ConfigPath; OutputFormat = $OutputFormat; OutputPath = $OutputPath; PassThru = $PassThru; Strict = $Strict; Quiet = $Quiet; NoColor = $NoColor; DeriveRemediate = $false }
if ($script:__V2Context.Quiet) { $InformationPreference = 'SilentlyContinue'; $VerbosePreference = 'SilentlyContinue' }
$script:NoColor = [bool]$script:__V2Context.NoColor
$ErrorActionPreference = 'Stop'

$RunState.isWindowsHost = ($env:OS -eq 'Windows_NT')
  $script:RunState = $RunState
}

. Initialize-Capability32Runtime -EntryBoundParameters $PSBoundParameters
if (-not $RunState.isWindowsHost) {
  $summary = [pscustomobject]@{
    ComputerName = $env:COMPUTERNAME
    Timestamp    = Get-Date
    Mode         = $Mode
    Supported    = $false
    Notes        = @('Skipped: this script is only supported on Windows hosts.')
  }
  $unsupportedResult = if ($Strict) { 'FAIL' } else { 'WARN' }
  $RunState.result = Get-V2ResultObject -ScriptName '32-Firewall-Logging-Audit.ps1' -Mode $Mode -Result $unsupportedResult -Findings @() -Summary $summary -Metadata @{ UnsupportedHost = $true }
  Write-ResultObject -ResultObject $RunState.result -OutputFormat $OutputFormat -OutputPath $OutputPath
  if ($PassThru) { $RunState.result }
  exit (Get-V2ExitCode -Result $unsupportedResult)
}

. (Join-Path $PSScriptRoot 'internal/32-Firewall-Logging-Audit.helpers.ps1')

# region Preconditions

Require-Admin
$null = Ensure-Cmdlet -Name 'Get-NetFirewallProfile'
$null = Ensure-Cmdlet -Name 'Set-NetFirewallProfile'

# endregion Preconditions

# region Execution

function Invoke-FirewallLoggingChange {
  param([Parameter(Mandatory)]$Desired, [Parameter(Mandatory)]$Cmdlet, [Parameter(Mandatory)][hashtable]$RunState, [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Before)

  $change = [pscustomobject]@{ After = $Before; LocalBefore = @() }
  if (-not $Desired.Usable -or $Before.Count -eq 0) { return $change }
  $change.LocalBefore = @(Get-FirewallProfileState -Findings $RunState.Findings)
  Invoke-FirewallLoggingRemediation -Desired $Desired.Settings -Cmdlet $Cmdlet -RunState $RunState
  $change.After = @(Get-FirewallProfileState -PolicyStore 'ActiveStore' -Findings $RunState.Findings)
  Set-FirewallLoggingResolvedFindings -FindingList $RunState.Findings -After $change.After -Desired $Desired.Settings
  return $change
}

function Add-FirewallFailOnHighFinding {
  param([Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[object]]$Findings)

  $highCount = @($Findings | Where-Object Severity -eq 'High').Count
  if ($highCount -eq 0) { return }
  Add-Finding -FindingList $Findings -Code 'FW-FailOnHigh' -Severity 'High' -Message ("FailOnHigh: {0} High severity finding(s) detected." -f $highCount) -TimeUtc
}

function Write-FirewallLoggingConsole {
  param([Parameter(Mandatory)]$Summary, [Parameter(Mandatory)]$Desired, [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[object]]$Findings)

  Write-ConsoleSummary -Summary $Summary -Findings (ConvertTo-ArrayList -InputObject $Findings) -Title 'Firewall Logging Audit' `
    -CustomFields ([ordered]@{
      Mode = $Summary.Mode; Source = $Desired.Source; LogFileName = $Desired.LogFileName; LogMaxSizeKB = [string]$Desired.LogMaxSizeKB
      EnableDropped = [string]$Desired.EnableDropped; EnableAllowed = [string]$Desired.EnableAllowed
    })
}

function Invoke-FirewallLoggingAudit {
  param(
    [Parameter(Mandatory)][System.Collections.IDictionary]$Bound,
    [Parameter(Mandatory)][string]$Mode,
    [Parameter(Mandatory)]$Cmdlet,
    [Parameter(Mandatory)][hashtable]$RunState,
    [switch]$Strict,
    [switch]$ShowSummary
  )

  $findings = Get-FindingsList
  $RunState.Findings = $findings
  $RunState.LogFileGiven = -not [string]::IsNullOrWhiteSpace([string]$Bound['LogFileName'])
  $desired = Get-FirewallLoggingDesired -Bound $Bound -Findings $findings
  $before = @(Get-FirewallProfileState -PolicyStore 'ActiveStore' -Findings $findings)
  foreach ($row in $before) { Add-FirewallProfileFinding -ProfileState $row -Desired $desired.Settings -Findings $findings }

  $change = [pscustomobject]@{ After = $before; LocalBefore = @() }
  if ($Mode -eq 'Remediate') { $change = Invoke-FirewallLoggingChange -Desired $desired -Cmdlet $Cmdlet -RunState $RunState -Before $before }
  if ($Bound['FailOnHigh']) { Add-FirewallFailOnHighFinding -Findings $findings }
  $summary = [pscustomobject]@{
    ComputerName  = $env:COMPUTERNAME
    Mode          = $Mode
    FindingsCount = $findings.Count
    Timestamp     = Get-Date
  }

  if ($Bound['ExportPath']) {
    Invoke-ReportExport -FindingList $findings -Summary $summary -Export {
      Save-CsvSet -Path $Bound['ExportPath'] -Table ([ordered]@{ summary = $summary; desired = $desired.Settings; findings = $findings.ToArray(); before = $before; after = $change.After })
    }
  }
  if ($ShowSummary) { Write-FirewallLoggingConsole -Summary $summary -Desired $desired.Settings -Findings $findings }

  # V2 output contract
  $resultToken = Get-OpenFindingResultToken -Findings $findings -Strict:$Strict -Failed:((-not $desired.Usable) -or (Test-FirewallLoggingRunFailed -Findings $findings))
  return Get-V2ResultObject -ScriptName '32-Firewall-Logging-Audit.ps1' -Mode $Mode -Result $resultToken -Findings (ConvertTo-ObjectArray -InputObject $findings) -Summary $summary `
    -Metadata @{ Desired = $desired.Settings; ProfilesBefore = $before; ProfilesAfter = $change.After; LocalProfilesBefore = $change.LocalBefore }
}

# endregion Execution

$v2Result = Invoke-FirewallLoggingAudit -Bound $PSBoundParameters -Mode $Mode -Cmdlet $PSCmdlet -RunState $RunState -Strict:$Strict -ShowSummary:(-not ($NoConsoleSummary -or $Quiet))
Write-ResultObject -ResultObject $v2Result -OutputFormat $OutputFormat -OutputPath $OutputPath
if ($PassThru) { $v2Result }
$resultToken = $v2Result.Result
exit (Get-V2ExitCode -Result $resultToken)
