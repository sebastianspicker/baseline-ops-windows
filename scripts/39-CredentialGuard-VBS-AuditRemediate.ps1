#Requires -RunAsAdministrator
#requires -version 5.1
<#
.SYNOPSIS
Audit + optional remediation for Credential Guard / VBS via registry (client-focused).

.DESCRIPTION
Microsoft notes that deleting the registry values may not disable Credential Guard; values must be set to 0, and a reboot is required.

Without an explicit target (parameter or configuration) Credential Guard counts as on with LsaCfgFlags 1 or 2, and
RequirePlatformSecurityFeatures 1 or 3 is accepted; an existing value of that kind is never changed. A Group Policy value
under HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeviceGuard wins over the local one: it is reported and the local value is
not written. The running state (Win32_DeviceGuard) is checked as well.

Best-practice output model (PowerShell 5.1):
- Pipeline: exactly one structured object (safe for Export-Csv / ConvertTo-Json / Where-Object).
- Console: formatted output uses Write-UiLine so the pipeline stays clean.

.PARAMETER Mode
Audit | Remediate

.PARAMETER ConfigPath
Optional JSON config path. A file that is missing, empty, not a JSON object or holds an invalid value ends the run with
FAIL before any change. Parameters given on the command line win over the file.

Supported JSON properties:
{
  "RequirePlatformSecurityFeatures": 1,
  "LsaCfgFlags": 2,
  "ExportPath": null,
  "ExportCsvBasePath": null,
  "ShowSummary": true
}

.PARAMETER RequirePlatformSecurityFeatures
1 = Secure Boot, 3 = Secure Boot + DMA protection.

.PARAMETER LsaCfgFlags
0 = Disabled, 1 = Enabled with UEFI lock, 2 = Enabled without lock (default).
1 sets a lock that cannot be undone through the registry and is written only when this value is given explicitly.

.PARAMETER ExportPath
Optional explicit JSON export path. Configuration cannot select this destination. Before the first change the old values
are also written next to it (or next to -OutputPath) as *.previous-values-<time>.json.

.PARAMETER ExportCsvBasePath
Optional explicit CSV export directory. Configuration cannot select this destination.

.PARAMETER ShowSummary
Write a readable console summary at the end (default: $true).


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
PSCustomObject with Summary, Current, After, Findings, Config.
.EXAMPLE
  .\39-CredentialGuard-VBS-AuditRemediate.ps1

#>


[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
  [ValidateSet('Audit', 'Remediate')]
  [string]$Mode = 'Audit',

  [string]$ConfigPath,

  [ValidateSet(1, 3)]
  [int]$RequirePlatformSecurityFeatures = 1,

  [ValidateSet(0, 1, 2)]
  [int]$LsaCfgFlags = 2,

  [string]$ExportPath,

  [string]$ExportCsvBasePath,

  [bool]$ShowSummary = $true

,
  [ValidateSet('Console','Json','Csv','None')][string]$OutputFormat = 'Console',
  [string]$OutputPath,
  [switch]$PassThru,
  [switch]$Strict,
  [switch]$Quiet,
  [switch]$NoColor
)

. (Join-Path $PSScriptRoot '_lib/Bootstrap.ps1')
function Initialize-Capability39Runtime {
  param($EntryBoundParameters)
  $RunState = @{

  }
Import-Module (Join-Path $script:LibPath 'Output.psm1') -Force
Import-Module (Join-Path $script:LibPath 'Common.psm1') -Force -DisableNameChecking
Import-Module (Join-Path $script:LibPath 'Registry.psm1') -Force -DisableNameChecking
Import-Module (Join-Path $script:LibPath 'JsonCatalog.psm1') -Force
Import-Module (Join-Path $script:LibPath 'Results.psm1') -Force
Import-Module (Join-Path $script:LibPath 'Console.psm1') -Force
Import-Module (Join-Path $script:LibPath Serialization.psm1) -Force


Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot 'internal/39-CredentialGuard-VBS-AuditRemediate.settings.ps1')
. (Join-Path $PSScriptRoot 'internal/39-CredentialGuard-VBS-AuditRemediate.presentation.ps1')
$script:__V2Context = Initialize-V2Context -ScriptName '39-CredentialGuard-VBS-AuditRemediate.ps1' -BoundParameters $EntryBoundParameters `
  -Values @{ Mode = $Mode; ConfigPath = $ConfigPath; OutputFormat = $OutputFormat; OutputPath = $OutputPath; PassThru = $PassThru; Strict = $Strict; Quiet = $Quiet; NoColor = $NoColor; DeriveRemediate = $false }
if ($script:__V2Context.Quiet) { $InformationPreference = 'SilentlyContinue'; $VerbosePreference = 'SilentlyContinue' }
$script:NoColor = [bool]$script:__V2Context.NoColor
$ErrorActionPreference = 'Stop'

$RunState.isWindowsHost = ($env:OS -eq 'Windows_NT')
  $script:RunState = $RunState
}

. Initialize-Capability39Runtime -EntryBoundParameters $PSBoundParameters
if (-not $RunState.isWindowsHost) {
  $summary = [pscustomobject]@{
    ComputerName = $env:COMPUTERNAME
    Timestamp    = Get-Date
    Mode         = $Mode
    Supported    = $false
    Notes        = @('Skipped: this script is only supported on Windows hosts.')
  }
  $unsupportedResult = if ($Strict) { 'FAIL' } else { 'WARN' }
  $RunState.result = Get-V2ResultObject -ScriptName '39-CredentialGuard-VBS-AuditRemediate.ps1' -Mode $Mode -Result $unsupportedResult -Findings @() -Summary $summary -Metadata @{ UnsupportedHost = $true }
  Write-ResultObject -ResultObject $RunState.result -OutputFormat $OutputFormat -OutputPath $OutputPath
  if ($PassThru) { $RunState.result }
  exit (Get-V2ExitCode -Result $unsupportedResult)
}

# -----------------------------
# Configuration
# -----------------------------

function Add-Capability39ConfigNumber {
  param([hashtable]$Values, $Config, [string]$Name, [int[]]$Allowed)
  $value = Get-OptionalProperty -Object $Config -Name $Name
  if ($null -eq $value) { return }
  if (($value -isnot [int] -and $value -isnot [long]) -or $value -notin $Allowed) { throw "$Name must be one of $($Allowed -join ', '): $value" }
  $Values[$Name] = [int]$value
}

function Add-Capability39ConfigOption {
  param([hashtable]$Values, $Config, [string]$Name, [type]$Type)
  $value = Get-OptionalProperty -Object $Config -Name $Name
  if ($null -eq $value) { return }
  if ($value -isnot $Type) { throw "$Name must be of type $($Type.Name): $value" }
  $Values[$Name] = $value
}

# Values of a usable configuration file; throws for a file or a value that cannot be used.
function Read-Capability39Config {
  param([AllowNull()][AllowEmptyString()][string]$Path)
  $values = @{}
  $config = Read-RequiredJsonFile -Path $Path -Label 'Credential Guard configuration'
  if ($null -eq $config) { return $values }
  Add-Capability39ConfigNumber -Values $values -Config $config -Name 'RequirePlatformSecurityFeatures' -Allowed 1, 3
  Add-Capability39ConfigNumber -Values $values -Config $config -Name 'LsaCfgFlags' -Allowed 0, 1, 2
  Add-Capability39ConfigOption -Values $values -Config $config -Name 'ExportPath' -Type ([string])
  Add-Capability39ConfigOption -Values $values -Config $config -Name 'ExportCsvBasePath' -Type ([string])
  Add-Capability39ConfigOption -Values $values -Config $config -Name 'ShowSummary' -Type ([bool])
  return $values
}

function Initialize-Capability39Settings {
  param([hashtable]$RunState, [System.Collections.IDictionary]$Bound)
  $values = @{}
  try { $values = Read-Capability39Config -Path $ConfigPath }
  catch {
    $RunState.configError = $_.Exception.Message
    Add-Finding -FindingList $RunState.findings -Code 'CG-ConfigLoadFailed' -Severity 'High' `
      -Message ("The configuration cannot be used; nothing was changed. {0}" -f $RunState.configError)
  }
  $RunState.configLoaded = [bool]$ConfigPath -and -not $RunState.configError
  $RunState.effective = @{ RequirePlatformSecurityFeatures = $RequirePlatformSecurityFeatures; LsaCfgFlags = $LsaCfgFlags; ShowSummary = $ShowSummary }
  # The command line wins over the file; a target is explicit when either of them names it.
  foreach ($name in 'RequirePlatformSecurityFeatures', 'LsaCfgFlags', 'ShowSummary') {
    if ($Bound.ContainsKey($name)) { $RunState.explicit[$name] = $true }
    elseif ($values.ContainsKey($name)) { $RunState.effective[$name] = $values[$name]; $RunState.explicit[$name] = $true }
  }
  $RunState.effective.ExportPath = Resolve-OperatorControlledOutputPath -ExplicitPath $ExportPath `
    -ConfiguredPath $values['ExportPath'] -SettingName 'ExportPath'
  $RunState.effective.ExportCsvBasePath = Resolve-OperatorControlledOutputPath -ExplicitPath $ExportCsvBasePath `
    -ConfiguredPath $values['ExportCsvBasePath'] -SettingName 'ExportCsvBasePath'
}

# -----------------------------
# Main
# -----------------------------

function New-Capability39Result {
  param([hashtable]$RunState, $Before, $After)
  return [pscustomobject]@{
    Summary = [pscustomobject]@{
      ComputerName        = $env:COMPUTERNAME
      Mode                = $Mode
      Target              = [pscustomobject]@{
        EnableVirtualizationBasedSecurity = 1
        RequirePlatformSecurityFeatures   = $RunState.effective.RequirePlatformSecurityFeatures
        LsaCfgFlags                       = $RunState.effective.LsaCfgFlags
      }
      RebootRequired      = $RunState.rebootRequired
      RegistryWriteFailed = $RunState.registryWriteFailed
      Compliant           = Test-Capability39Compliant -RunState $RunState
      FindingsCount       = $RunState.findings.Count
      Changes             = $RunState.changes
      Timestamp           = Get-Date
    }
    Current  = $Before
    After    = $After
    Findings = $RunState.findings
    Config   = [pscustomobject]@{
      ConfigPath = $(if ($ConfigPath) { '[configured path]' } else { $null })
      Meta       = [pscustomobject]@{ Loaded = $RunState.configLoaded; Error = $RunState.configError }
      Warnings   = @()
      Effective  = [pscustomobject]$RunState.effective
    }
  }
}

function Invoke-Capability39Main {
  param($EntryCmdlet, [hashtable]$RunState, [System.Collections.IDictionary]$Bound)
  Require-Admin
  $RunState.entry = $EntryCmdlet
  $RunState.findings = Get-FindingsList
  $RunState.explicit = @{}
  $RunState.changes = New-Object System.Collections.Generic.List[string]
  $RunState.previousValues = @()
  $RunState.configError = $null
  $RunState.rebootRequired = $false
  $RunState.registryWriteFailed = $false
  Initialize-Capability39Settings -RunState $RunState -Bound $Bound
  $RunState.settings = @(Get-Capability39Setting -RunState $RunState)
  foreach ($setting in $RunState.settings) { Add-Capability39SettingFinding -RunState $RunState -Setting $setting }
  Add-Capability39LockNote -RunState $RunState
  $before = Get-Capability39State
  if ($Mode -eq 'Remediate') { Invoke-Capability39Remediation -RunState $RunState }
  Add-Capability39RuntimeFinding -RunState $RunState
  $RunState.result = New-Capability39Result -RunState $RunState -Before $before -After (Get-Capability39State)
  Invoke-ReportExport -FindingList $RunState.findings -Summary $RunState.result.Summary -Export { Export-Capability39Result -RunState $RunState }
  if ($RunState.effective.ShowSummary -and -not $Quiet) { Write-PrettySummary -Result $RunState.result -RunState $RunState }
}
. Invoke-Capability39Main -EntryCmdlet $PSCmdlet -RunState $RunState -Bound $PSBoundParameters

# V2 output contract
function Get-Capability39ResultToken {
  param([hashtable]$RunState)
  return (Get-OpenFindingResultToken -Findings @($RunState.findings) -Strict:([bool]$Strict) -Failed:([bool]($RunState.registryWriteFailed -or $RunState.configError)))
}
$resultToken = Get-Capability39ResultToken -RunState $RunState
$v2Result = Get-V2ResultObject -ScriptName '39-CredentialGuard-VBS-AuditRemediate.ps1' -Mode $Mode -Result $resultToken -Findings (ConvertTo-ObjectArray -InputObject $RunState.findings.ToArray()) -Summary $RunState.result.Summary -Metadata @{ Current = $RunState.result.Current; After = $RunState.result.After; Config = $RunState.result.Config; PreviousValues = @($RunState.previousValues) }
Write-ResultObject -ResultObject $v2Result -OutputFormat $OutputFormat -OutputPath $OutputPath
if ($PassThru) { $v2Result }
exit (Get-V2ExitCode -Result $resultToken)
