#Requires -RunAsAdministrator
#requires -version 5.1
<#
.SYNOPSIS
Audit/remediate Windows PowerShell 5.1 logging policies via registry policy keys.

.DESCRIPTION
Targets policy keys under:
HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell

Optionally reads a JSON config. Without a file the defaults apply. A file that is named but cannot be used
(missing, empty, invalid, wrong type), or an unusable parameter value, gives FAIL and changes nothing.
Computer Configuration policies (HKLM) take precedence over User Configuration (HKCU).

Module names are written as value names (name = data = module name). Names that are already configured stay.

The transcript folder is created with full access for Administrators and SYSTEM; users may create and write their own
files but not read those of others. An existing folder is used only when its owner and access list, and those of the
folders in it, are that strict; otherwise transcription is not configured and the result is FAIL. The access list of a
network folder is not checked, which is reported as information.

Every change asks for confirmation on its own and is read back. The previous values are in Metadata.Previous.

.PARAMETER Mode
Audit | Remediate

.PARAMETER ConfigJsonPath
Optional JSON path supplied with $ConfigJsonPath. -ConfigPath means the same file; naming two different files gives
FAIL.

.PARAMETER IncludeHKCU
Also read HKCU policy keys for informational purposes (HKLM still wins).

.PARAMETER TranscriptOutputDirectory
Explicit transcript output directory, as a full path. JSON TranscriptOutputDirectory is ignored;
the built-in ProgramData destination is used when this parameter is omitted.

.PARAMETER EnableTranscription
Enable transcription policy (accepts: $true/$false, true/false, 1/0).

.PARAMETER EnableInvocationHeader
Enable invocation header policy for transcription (accepts: $true/$false, true/false, 1/0).

.PARAMETER EnableScriptBlockLogging
Enable Script Block Logging policy (accepts: $true/$false, true/false, 1/0).

.PARAMETER EnableScriptBlockInvocationLogging
Enable Script Block Invocation Logging (accepts: $true/$false, true/false, 1/0).

.PARAMETER EnableModuleLogging
Enable Module Logging policy (accepts: $true/$false, true/false, 1/0).

.PARAMETER ModuleNames
Modules to log (value names below ModuleLogging\ModuleNames). Use @('*') for all.

.PARAMETER ExportPath
Optional CSV export of the Summary object.

.PARAMETER QuietConsole
If set, suppresses formatted console output (no Write-UiLine summary).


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

.PARAMETER NoColor
  Disable colored output.

.OUTPUTS
Exactly one structured object to the pipeline:
PSCustomObject with properties:
- Summary
- Findings (array)
- Current (HKLM/HKCU/Effective) Before/After

.NOTES
PowerShell 5.1 compatible.
ConvertFrom-Json in Windows PowerShell 5.1 fails on JSON comments.
.EXAMPLE
  .\31-PowerShell-Logging-Baseline.ps1

#>


[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
  [ValidateSet('Audit', 'Remediate')]
  [string]$Mode = 'Audit',

  [string]$ConfigJsonPath,

  [switch]$IncludeHKCU,

  [string]$TranscriptOutputDirectory,

  [object]$EnableTranscription,
  [object]$EnableInvocationHeader,
  [object]$EnableScriptBlockLogging,
  [object]$EnableScriptBlockInvocationLogging,
  [object]$EnableModuleLogging,

  [string[]]$ModuleNames,

  [string]$ExportPath,

  [switch]$QuietConsole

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
function Initialize-Capability31Runtime {
  param($EntryBoundParameters)
  $RunState = @{

  }
Import-Module (Join-Path $script:LibPath 'Output.psm1') -Force
Import-Module (Join-Path $script:LibPath 'Common.psm1') -Force -DisableNameChecking
Import-Module (Join-Path $script:LibPath 'Console.psm1') -Force
Import-Module (Join-Path $script:LibPath 'Registry.psm1') -Force -DisableNameChecking
Import-Module (Join-Path $script:LibPath 'Validation.psm1') -Force
Import-Module (Join-Path $script:LibPath 'JsonCatalog.psm1') -Force
Import-Module (Join-Path $script:LibPath 'Results.psm1') -Force
Import-Module (Join-Path $script:LibPath Serialization.psm1) -Force


Set-StrictMode -Version Latest
$script:__V2Context = Initialize-V2Context -ScriptName '31-PowerShell-Logging-Baseline.ps1' -BoundParameters $EntryBoundParameters `
  -Values @{ Mode = $Mode; ConfigPath = $ConfigPath; OutputFormat = $OutputFormat; OutputPath = $OutputPath; PassThru = $PassThru; Strict = $Strict; Quiet = $Quiet; NoColor = $NoColor; DeriveRemediate = $false }
if ($script:__V2Context.Quiet) { $InformationPreference = 'SilentlyContinue'; $VerbosePreference = 'SilentlyContinue' }
$script:NoColor = [bool]$script:__V2Context.NoColor
$ErrorActionPreference = 'Stop'
  $script:RunState = $RunState
}

. Initialize-Capability31Runtime -EntryBoundParameters $PSBoundParameters

. (Join-Path $PSScriptRoot 'internal/31-PowerShell-Logging-Baseline.settings.ps1')
. (Join-Path $PSScriptRoot 'internal/31-PowerShell-Logging-Baseline.policy.ps1')
. (Join-Path $PSScriptRoot 'internal/31-PowerShell-Logging-Baseline.transcript.ps1')
. (Join-Path $PSScriptRoot 'internal/31-PowerShell-Logging-Baseline.remediate.ps1')

function Format-PolicyValue {
  param([object]$Value)
  if ($null -eq $Value) { return 'NotConfigured' }
  return [string]$Value
}

function Write-PowerShellLoggingSummary {
  param(
    [Parameter(Mandatory)]$Summary,
    [AllowNull()]$Effective,
    [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[object]]$Findings
  )

  $names = Get-OptionalProperty -Object $Effective -Name 'ModuleNames_Configured'
  $namesText = if ($names) { @($names.PSObject.Properties | ForEach-Object { "{0}={1}" -f $_.Name, $_.Value }) -join '; ' } else { 'NotConfigured' }
  $customFields = [ordered]@{
    'Mode'          = $Summary.Mode
    'Transcript'    = ("{0} (target={1})" -f (Format-PolicyValue (Get-OptionalProperty -Object $Effective -Name 'Transcription_EnableTranscripting')), $Summary.Target_EnableTranscription)
    'SBLogging'     = ("{0} (target={1})" -f (Format-PolicyValue (Get-OptionalProperty -Object $Effective -Name 'ScriptBlock_EnableScriptBlockLogging')), $Summary.Target_EnableScriptBlockLogging)
    'ModuleLog'     = ("{0} (target={1})" -f (Format-PolicyValue (Get-OptionalProperty -Object $Effective -Name 'Module_EnableModuleLogging')), $Summary.Target_EnableModuleLogging)
    'ModuleNames'   = $namesText
    'TranscriptDir' = Format-PolicyValue (Get-OptionalProperty -Object $Effective -Name 'Transcription_OutputDirectory')
  }
  Write-ConsoleSummary -Summary $Summary -Findings (ConvertTo-ArrayList -InputObject $Findings) -Title 'PowerShell Logging Baseline' -CustomFields $customFields
}

function Get-PowerShellLoggingSummary {
  param([Parameter(Mandatory)]$Target, [Parameter(Mandatory)][hashtable]$RunState, [Parameter(Mandatory)][string]$Mode, [switch]$IncludeHKCU, [string]$ConfigJsonPath)

  [pscustomobject]@{
    ComputerName        = $env:COMPUTERNAME
    Mode                = $Mode
    FindingsCount       = $RunState.Findings.Count
    RegistryWriteFailed = $RunState.registryWriteFailed
    Timestamp           = Get-Date

    Target_TranscriptOutputDirectory          = $Target.TranscriptOutputDirectory
    Target_EnableTranscription                = $Target.EnableTranscription
    Target_EnableInvocationHeader             = $Target.EnableInvocationHeader
    Target_EnableScriptBlockLogging           = $Target.EnableScriptBlockLogging
    Target_EnableScriptBlockInvocationLogging = $Target.EnableScriptBlockInvocationLogging
    Target_EnableModuleLogging                = $Target.EnableModuleLogging
    Target_ModuleNames                        = @($Target.ModuleNames)

    ConfigJsonPath                            = if ($ConfigJsonPath) { '[configured path]' } else { $null }
    PolicyBasePath                            = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell'
    IncludeHKCU                               = [bool]$IncludeHKCU
  }
}

function Add-PowerShellLoggingAuditFinding {
  param($State, [Parameter(Mandatory)]$Target, [Parameter(Mandatory)][string]$Mode, [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[object]]$Findings)

  if ($Target.EnableTranscription) {
    if (-not (Test-PathUnderRoot -Path $Target.TranscriptOutputDirectory -Root ([Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData)))) {
      Add-Finding -FindingList $Findings -Code 'PSLOG-TranscriptPathNotProgramData' -Severity 'Info' -Message 'Transcript output directory is not under ProgramData (review ACLs and data exposure risk).'
    }
    Add-TranscriptDirectoryFinding -Path $Target.TranscriptOutputDirectory -Findings $Findings
  }
  if ($State) {
    Add-PowerShellLoggingSwitchFinding -Current $State.Effective -Target $Target -Findings $Findings
    Add-PowerShellLoggingTargetFinding -Current $State.Effective -Target $Target -Findings $Findings
  }
  if ($Target.EnableScriptBlockLogging -and $Mode -eq 'Audit') {
    Add-Finding -FindingList $Findings -Code 'PSLOG-Recommend-ProtectedEventLogging' -Severity 'Info' -Message 'Consider enabling Protected Event Logging when using Script Block Logging beyond diagnostics.'
  }
}

# Info findings and findings corrected by this run never raise the token; failures of the run always FAIL.
function Get-Capability31ResultToken {
  param([hashtable]$RunState)
  return (Get-OpenFindingResultToken -Findings @($RunState.Findings) -Strict:([bool]$Strict) -Failed:([bool]($RunState.registryWriteFailed -or $RunState['failed'])))
}

# ---------------------------
# Main
# ---------------------------
if ($env:OS -ne 'Windows_NT') {
  $summary = [pscustomobject]@{
    ComputerName = $env:COMPUTERNAME
    Timestamp    = Get-Date
    Mode         = $Mode
    Supported    = $false
    Notes        = @('Skipped: PowerShell logging baseline auditing is only supported on Windows hosts.')
  }

  $unsupportedResult = if ($Strict) { 'FAIL' } else { 'WARN' }
  $result = Get-V2ResultObject -ScriptName '31-PowerShell-Logging-Baseline.ps1' -Mode $Mode -Result $unsupportedResult -Findings @() -Summary $summary -Metadata @{ UnsupportedHost = $true }
  Write-ResultObject -ResultObject $result -OutputFormat $OutputFormat -OutputPath $OutputPath
  if ($PassThru) { $result }
  exit (Get-V2ExitCode -Result $unsupportedResult)
}

# Returns the policy after the changes; findings that the changes fixed are marked resolved.
function Invoke-PowerShellLoggingChange {
  param([Parameter(Mandatory)]$Target, [Parameter(Mandatory)]$Cmdlet, [Parameter(Mandatory)][hashtable]$RunState, [switch]$IncludeHKCU)

  Invoke-PowerShellLoggingRemediation -Target $Target -Cmdlet $Cmdlet -RunState $RunState
  $after = Get-PowerShellLoggingState -IncludeHKCU:$IncludeHKCU -Findings $RunState.Findings
  if ($after) { Set-PowerShellLoggingResolvedFindings -FindingList $RunState.Findings -After $after.Effective -WriteFailed $RunState.registryWriteFailed -Target $Target }
  return $after
}

function Test-PowerShellLoggingRunIncomplete {
  param([Parameter(Mandatory)][bool]$Usable, $Before, $After, [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[object]]$Findings)

  if (-not $Usable -or -not $Before -or -not $After) { return $true }
  return (@($Findings | Where-Object { $_.Code -in 'PSLOG-TranscriptDirRefused', 'PSLOG-TranscriptDirNotChecked' }).Count -gt 0)
}

function Get-PowerShellLoggingComparison {
  param($Before, $After, [switch]$IncludeHKCU)

  $user = if ($IncludeHKCU) { [pscustomobject]@{ Before = Get-OptionalProperty -Object $Before -Name 'HKCU'; After = Get-OptionalProperty -Object $After -Name 'HKCU' } }
  [pscustomobject]@{
    HKLM      = [pscustomobject]@{ Before = Get-OptionalProperty -Object $Before -Name 'HKLM'; After = Get-OptionalProperty -Object $After -Name 'HKLM' }
    HKCU      = $user
    Effective = [pscustomobject]@{ Before = Get-OptionalProperty -Object $Before -Name 'Effective'; After = Get-OptionalProperty -Object $After -Name 'Effective' }
  }
}

function Invoke-PowerShellLoggingAudit {
  param(
    [Parameter(Mandatory)][System.Collections.IDictionary]$Bound,
    [Parameter(Mandatory)][string]$Mode,
    [Parameter(Mandatory)]$Cmdlet,
    [Parameter(Mandatory)][hashtable]$RunState
  )

  $includeUser = [bool]$Bound['IncludeHKCU']
  $RunState.Findings = Get-FindingsList
  $RunState.Previous = [System.Collections.Generic.List[object]]::new()
  $RunState.registryWriteFailed = $false

  $settings = Get-PowerShellLoggingSettings -Bound $Bound -Findings $RunState.Findings
  $target = $settings.Target
  $before = Get-PowerShellLoggingState -IncludeHKCU:$includeUser -Findings $RunState.Findings
  Add-PowerShellLoggingAuditFinding -State $before -Target $target -Mode $Mode -Findings $RunState.Findings

  $after = $before
  if ($Mode -eq 'Remediate' -and $settings.Usable -and $before) {
    $after = Invoke-PowerShellLoggingChange -Target $target -Cmdlet $Cmdlet -RunState $RunState -IncludeHKCU:$includeUser
  }
  $RunState.failed = Test-PowerShellLoggingRunIncomplete -Usable $settings.Usable -Before $before -After $after -Findings $RunState.Findings

  $summary = Get-PowerShellLoggingSummary -Target $target -RunState $RunState -Mode $Mode -IncludeHKCU:$includeUser -ConfigJsonPath $Bound['ConfigJsonPath']
  if ($Bound['ExportPath']) { Invoke-ReportExport -FindingList $RunState.Findings -Summary $summary -Export { Save-Csv -InputObject $summary -Path $Bound['ExportPath'] } }
  if (-not $Bound['QuietConsole'] -and -not $Bound['Quiet']) {
    Write-PowerShellLoggingSummary -Summary $summary -Effective (Get-OptionalProperty -Object $after -Name 'Effective') -Findings $RunState.Findings
  }

  # V2 output contract
  $resultToken = Get-Capability31ResultToken -RunState $RunState
  $current = Get-PowerShellLoggingComparison -Before $before -After $after -IncludeHKCU:$includeUser
  return Get-V2ResultObject -ScriptName '31-PowerShell-Logging-Baseline.ps1' -Mode $Mode -Result $resultToken -Findings (ConvertTo-ObjectArray -InputObject $RunState.Findings.ToArray()) -Summary $summary -Metadata @{ Current = $current; Previous = $RunState.Previous.ToArray() }
}

Require-Admin
$v2Result = Invoke-PowerShellLoggingAudit -Bound $PSBoundParameters -Mode $Mode -Cmdlet $PSCmdlet -RunState $RunState
Write-ResultObject -ResultObject $v2Result -OutputFormat $OutputFormat -OutputPath $OutputPath
if ($PassThru) { $v2Result }
$resultToken = $v2Result.Result
exit (Get-V2ExitCode -Result $resultToken)
