#Requires -RunAsAdministrator
#requires -version 5.1
<#
.SYNOPSIS
Audit + optional remediation for Microsoft Defender (PowerShell 5.1):
- Controlled Folder Access (CFA)
- Network Protection (NP)

.DESCRIPTION
- Pipeline outputs ONLY structured objects (one final result object).
- Colorized, sectioned console output uses Write-UiLine only.
- Without a configuration the documented parameter defaults apply. A configuration that is missing, empty, not a JSON
  object or holds an unknown value ends the run with FAIL before any change.
- Remediate confirms, writes and reads back every preference on its own.
- Optional CSV export of the summary object. Before the first change the old values are also written next to it (or
  next to -OutputPath) as *.previous-values-<time>.json.


.PARAMETER ConfigPath
  The same file as ConfigJsonPath when that is not given. Two different files are refused.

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
Defender.AuditResult with properties:
- Summary
- Findings[]
- Before
- After

.PARAMETER Mode
Audit only or remediate.

.PARAMETER EnableControlledFolderAccess
Target state for Controlled Folder Access.

.PARAMETER EnableNetworkProtection
Target state for Network Protection.

.PARAMETER ApplyNetworkProtectionServerPrereqs
Apply server prerequisites for Network Protection when needed.

.PARAMETER DisableDatagramProcessingOnWinServer
Disable datagram processing on Windows Server when applying prerequisites.

.PARAMETER ConfigJsonPath
Optional JSON config path for overrides. Parameters given on the command line win.

.PARAMETER ExportPath
Optional explicit CSV export path. JSON ExportPath is ignored.

.EXAMPLE
  .\44-Defender-Ransomware-NetworkProtection-AuditRemediate.ps1

#>


[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
  [ValidateSet('Audit','Remediate')]
  [string]$Mode = 'Audit',

  [ValidateSet('Disabled','Enabled','AuditMode','BlockDiskModificationOnly','AuditDiskModificationOnly')]
  [string]$EnableControlledFolderAccess = 'Enabled',

  [ValidateSet('Disabled','Enabled','AuditMode')]
  [string]$EnableNetworkProtection = 'Enabled',

  [switch]$ApplyNetworkProtectionServerPrereqs,

  [bool]$DisableDatagramProcessingOnWinServer = $true,

  [string]$ConfigJsonPath,

  [string]$ExportPath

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
function Initialize-Capability44Runtime {
  param($EntryBoundParameters)
  $RunState = @{
    ApplyNetworkProtectionServerPrereqs = [bool]$ApplyNetworkProtectionServerPrereqs
    DisableDatagramProcessingOnWinServer = $DisableDatagramProcessingOnWinServer
    EnableControlledFolderAccess = $EnableControlledFolderAccess
    EnableNetworkProtection = $EnableNetworkProtection
    ExportPath = $ExportPath
  }
Import-Module (Join-Path $script:LibPath 'Output.psm1') -Force
Import-Module (Join-Path $script:LibPath 'Common.psm1') -Force -DisableNameChecking
Import-Module (Join-Path $script:LibPath 'Results.psm1') -Force
Import-Module (Join-Path $script:LibPath 'External.psm1') -Force -DisableNameChecking
Import-Module (Join-Path $script:LibPath 'JsonCatalog.psm1') -Force
Import-Module (Join-Path $script:LibPath Serialization.psm1) -Force


Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot 'internal/44-Defender-Ransomware-NetworkProtection-AuditRemediate.presentation.ps1')
. (Join-Path $PSScriptRoot 'internal/44-Defender-Ransomware-NetworkProtection-AuditRemediate.settings.ps1')
$script:__V2Context = Initialize-V2Context -ScriptName '44-Defender-Ransomware-NetworkProtection-AuditRemediate.ps1' -BoundParameters $EntryBoundParameters `
  -Values @{ Mode = $Mode; ConfigPath = $ConfigPath; OutputFormat = $OutputFormat; OutputPath = $OutputPath; PassThru = $PassThru; Strict = $Strict; Quiet = $Quiet; NoColor = $NoColor; DeriveRemediate = $false }
if ($script:__V2Context.Quiet) { $InformationPreference = 'SilentlyContinue'; $VerbosePreference = 'SilentlyContinue' }
$script:NoColor = [bool]$script:__V2Context.NoColor
$ErrorActionPreference = 'Stop'

$RunState.isWindowsHost = ($env:OS -eq 'Windows_NT')
  $script:RunState = $RunState
}

. Initialize-Capability44Runtime -EntryBoundParameters $PSBoundParameters
if (-not $RunState.isWindowsHost) {
  $RunState.summary = [pscustomobject]@{
    ComputerName = $env:COMPUTERNAME
    Timestamp    = Get-Date
    Mode         = $Mode
    Supported    = $false
    Notes        = @('Skipped: this script is only supported on Windows hosts.')
  }
  $unsupportedResult = if ($Strict) { 'FAIL' } else { 'WARN' }
  $result = Get-V2ResultObject -ScriptName '44-Defender-Ransomware-NetworkProtection-AuditRemediate.ps1' -Mode $Mode -Result $unsupportedResult -Findings @() -Summary $RunState.summary -Metadata @{ UnsupportedHost = $true }
  Write-ResultObject -ResultObject $result -OutputFormat $OutputFormat -OutputPath $OutputPath
  if ($PassThru) { $result }
  exit (Get-V2ExitCode -Result $unsupportedResult)
}

# -----------------------------
# Configuration
# -----------------------------

function Get-SafeBool {
  param([AllowNull()]$Value)
  if ($Value -is [bool]) { return $Value }
  switch -Regex ([string]$Value) {
    '^(1|true|yes|y|on)$' { return $true }
    '^(0|false|no|n|off)$' { return $false }
    default { return $null }
  }
}

# The accepted value in its canonical spelling; throws for one that is not allowed.
function Resolve-Capability44ConfigValue {
  param([string]$Name, $Value)
  $tokens = @{
    EnableControlledFolderAccess = 'Disabled', 'Enabled', 'AuditMode', 'BlockDiskModificationOnly', 'AuditDiskModificationOnly'
    EnableNetworkProtection      = 'Disabled', 'Enabled', 'AuditMode'
  }
  if ($Name -eq 'ExportPath') { $valid = if ($Value -is [string]) { $Value } }
  elseif ($tokens.ContainsKey($Name)) { $valid = $tokens[$Name] | Where-Object { $_ -ieq [string]$Value } | Select-Object -First 1 }
  else { $valid = Get-SafeBool -Value $Value }
  if ($null -eq $valid) { throw "$Name is not valid: $Value" }
  return $valid
}

function Read-Capability44Config {
  param([AllowNull()][AllowEmptyString()][string]$Path)
  $values = @{}
  $config = Read-RequiredJsonFile -Path $Path -Label 'Defender configuration'
  if ($null -eq $config) { return $values }
  foreach ($name in 'EnableControlledFolderAccess', 'EnableNetworkProtection', 'ApplyNetworkProtectionServerPrereqs', 'DisableDatagramProcessingOnWinServer', 'ExportPath') {
    $value = Get-OptionalProperty -Object $config -Name $name
    if ($null -ne $value) { $values[$name] = Resolve-Capability44ConfigValue -Name $name -Value $value }
  }
  return $values
}

function Resolve-Capability44ConfigPath {
  param([AllowNull()][string]$Own, [AllowNull()][string]$Common)
  if ([string]::IsNullOrWhiteSpace($Own)) { return $Common }
  if (-not [string]::IsNullOrWhiteSpace($Common) -and $Common -ne $Own) { throw 'ConfigPath and ConfigJsonPath name different files.' }
  return $Own
}

function Initialize-Capability44Settings {
  param([hashtable]$RunState, [System.Collections.IDictionary]$Bound)
  $values = @{}
  $RunState.configPath = $null
  try {
    $RunState.configPath = Resolve-Capability44ConfigPath -Own $ConfigJsonPath -Common $ConfigPath
    $values = Read-Capability44Config -Path $RunState.configPath
  } catch {
    $RunState.failed = $true
    Add-Finding -FindingList $RunState.findingList -Code 'CFG-JSON-LoadFailed' -Severity 'High' `
      -Message "The configuration cannot be used; nothing was changed. $($_.Exception.Message)"
  }
  # The command line wins over the file.
  foreach ($name in 'EnableControlledFolderAccess', 'EnableNetworkProtection', 'ApplyNetworkProtectionServerPrereqs', 'DisableDatagramProcessingOnWinServer') {
    if (-not $Bound.ContainsKey($name) -and $values.ContainsKey($name)) { $RunState[$name] = $values[$name] }
  }
  $RunState.ExportPath = Resolve-OperatorControlledOutputPath -ExplicitPath $RunState.ExportPath `
    -ConfiguredPath $values['ExportPath'] -SettingName 'ExportPath'
}

# -----------------------------
# Main
# -----------------------------

# Current operating system and preferences; $false (with a finding) when either cannot be read.
function Read-Capability44Machine {
  param([hashtable]$RunState)
  try {
    Ensure-Cmdlet -Name 'Get-MpPreference' | Out-Null
    Ensure-Cmdlet -Name 'Set-MpPreference' | Out-Null
    $RunState.os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
    $RunState.isServer = ($RunState.os.ProductType -ne 1)
    $RunState.before = Get-Capability44State -Phase 'Before'
    return $true
  } catch {
    if ($Mode -eq 'Remediate') { $RunState.failed = $true }
    Add-Finding -FindingList $RunState.findingList -Code 'DEF-ReadFailed' -Severity 'High' `
      -Message "The operating system or the Defender preferences could not be checked: $($_.Exception.Message)"
    return $false
  }
}

function New-Capability44Summary {
  param([hashtable]$RunState)
  return [pscustomobject]@{
    PSTypeName      = 'Defender.AuditSummary'
    ComputerName    = $env:COMPUTERNAME
    OS              = Get-OptionalProperty -Object $RunState.os -Name 'Caption'
    Version         = Get-OptionalProperty -Object $RunState.os -Name 'Version'
    IsServer        = $RunState.isServer
    Mode            = $Mode
    Timestamp       = (Get-Date)
    FindingsCount   = $RunState.findingList.Count
    DesiredCFA      = $RunState.EnableControlledFolderAccess
    DesiredNP       = $RunState.EnableNetworkProtection
    ApplyNPPrereqs  = [bool]$RunState.ApplyNetworkProtectionServerPrereqs
    DisableDatagram = [bool]$RunState.DisableDatagramProcessingOnWinServer
    ConfigJsonPath  = $(if ($RunState.configPath) { '[configured path]' } else { $null })
    ExportPath      = $RunState.ExportPath
  }
}

function Invoke-Capability44Assessment {
  param([hashtable]$RunState)
  # Read before the machine is queried: only an unusable configuration has failed the run so far.
  $blocked = $RunState.failed
  if (-not (Read-Capability44Machine -RunState $RunState)) { return }
  $RunState.preferences = @(Get-Capability44Preference -RunState $RunState)
  foreach ($preference in $RunState.preferences) { Add-Capability44DriftFinding -RunState $RunState -Preference $preference }
  Add-Capability44ServerNote -RunState $RunState
  if ($Mode -eq 'Remediate' -and -not $blocked) { Invoke-Capability44Remediation -RunState $RunState }
  $RunState.after = Get-Capability44AfterState -RunState $RunState
}

function Invoke-Capability44Main {
  param($EntryBoundParameters, $EntryCmdlet, [hashtable]$RunState)
  Require-Admin
  $RunState.entry = $EntryCmdlet
  $RunState.findingList = Get-FindingsList
  $RunState.changes = New-Object System.Collections.Generic.List[string]
  $RunState.previousValues = @()
  $RunState.failed = $false
  $RunState.os = $null
  $RunState.isServer = $false
  $RunState.before = $null
  $RunState.after = $null
  Initialize-Capability44Settings -RunState $RunState -Bound $EntryBoundParameters
  Invoke-Capability44Assessment -RunState $RunState
  $RunState.summary = New-Capability44Summary -RunState $RunState
  if ($RunState.ExportPath) { Invoke-ReportExport -FindingList $RunState.findingList -Summary $RunState.summary -Export { Save-Csv -InputObject @($RunState.summary) -Path $RunState.ExportPath } }
  if ($RunState.before -and $RunState.after -and -not $Quiet) {
    Write-ConsoleReport -Summary $RunState.summary -Before $RunState.before -After $RunState.after -FindingList $RunState.findingList -RunState $RunState
  }
}
. Invoke-Capability44Main -EntryBoundParameters $PSBoundParameters -EntryCmdlet $PSCmdlet -RunState $RunState

# -----------------------------
# Pipeline output (objects only)
# -----------------------------

# V2 output contract
function Get-Capability44ResultToken {
  param([hashtable]$RunState)
  return (Get-OpenFindingResultToken -Findings @($RunState.findingList) -Strict:([bool]$Strict) -Failed:([bool]$RunState.failed))
}
$resultToken = Get-Capability44ResultToken -RunState $RunState
$v2Result = Get-V2ResultObject -ScriptName '44-Defender-Ransomware-NetworkProtection-AuditRemediate.ps1' -Mode $Mode -Result $resultToken -Findings (ConvertTo-ObjectArray -InputObject $RunState.findingList) -Summary $RunState.summary -Metadata @{ Before = $RunState.before; After = $RunState.after; Changes = @($RunState.changes); PreviousValues = @($RunState.previousValues) }
Write-ResultObject -ResultObject $v2Result -OutputFormat $OutputFormat -OutputPath $OutputPath
if ($PassThru) { $v2Result }
exit (Get-V2ExitCode -Result $resultToken)
