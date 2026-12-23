#requires -version 5.1
<#
.SYNOPSIS
  Audits Windows hardware security posture (TPM, Secure Boot, BitLocker, BIOS) and evaluates it against a simple baseline catalog.

.DESCRIPTION
  This script performs a local hardware security audit and produces:
  - With -PassThru, a single v2 result object on the success output stream.
  - A human-readable, colorized console summary (written via Write-UiLine/Write-Information only).
  - A JSON “proof” file containing the full structured result.
  - A Windows Event Log entry in the Application log for monitoring/alerting.

  The baseline (expected values) is taken from a "catalog" JSON. Without -CatalogPath and -ConfigPath, built-in
  defaults apply. A file that is given but cannot be used ends the run as FAIL.

  Checks performed:
  - TPM:
    - Presence and basic identity (e.g., SpecVersion, Manufacturer)
    - Status: Owned, Enabled, Activated, Ready (queried via TPM provider methods where available)
    - Optional hint whether a firmware TPM is used (only if the property exists on the platform)
  - Secure Boot:
    - Determines if Secure Boot is enabled
  - BitLocker:
    - Determines if the OS volume is protected (ProtectionStatus)
    - Captures additional diagnostics (encryption percentage, volume status, method) for troubleshooting
  - BIOS:
    - Captures basic BIOS inventory fields (serial, version, vendor, release date)

.PARAMETER CatalogPath
  Optional path to a compliance catalog JSON file.
  If provided, it is used instead of the catalog that the configuration file names.
  A setting that the catalog leaves out or sets to null keeps its built-in default. With AllowFirmware set to false
  in a catalog, a TPM type that Windows does not report is a finding.

  Expected catalog schema (example):
  {
    "TPM": {
      "MinVersion": "2.0",
      "OwnerRequired": true,
      "PCRsRequired": [7],
      "AllowFirmware": false,
      "BitLockerRequired": true,
      "SecureBootRequired": true
    },
    "Proof": {
      "OutFile": null
    }
  }

.PARAMETER ConfigPath
  Optional path to a configuration JSON file. It must name a catalog on a local drive in:
    Hardware.CatalogPath

  This provides a central indirection so that the catalog location can be controlled without changing the script.

.PARAMETER Strict
  Every open finding ends as FAIL instead of WARN.
  A compliant result writes an Information event (EventId 4890), a non-compliant one a Warning event (EventId 4900).


.PARAMETER Mode
  Execution mode. The script only audits: 'Remediate' changes nothing.

.PARAMETER OutputFormat
  Output format: Console, Json, Csv, or None.

.PARAMETER OutputPath
  File path for Json/Csv output.

.PARAMETER PassThru
  Emit structured v2 result object to pipeline.

.PARAMETER Quiet
  Suppress console output.

.PARAMETER NoColor
  Disable colored output.

.OUTPUTS
  System.Management.Automation.PSCustomObject

  With -PassThru, one v2 result object. Its Summary holds ComputerName, Timestamp, Drifts, Errors,
  FatalComplianceFailure, EventSourceSucceeded and EventWriteSucceeded.
  The full observation (Time, Hostname, Context, Results with TPM, SecureBoot, BitLocker, BIOS, OverallOk, Drifts
  and Notes, and Errors) is written to the proof file.

.NOTES
  Event logging:
  - The script writes to the Application log using a dedicated Source name.
  - If the Source cannot be created/used (for example due to permissions), the script falls back to writing the event message to the console.

  JSON proof file:
  - Catalog Proof.OutFile is ignored; the built-in proof path is used.
  - The directory is created automatically if needed.

  Platform variability:
  - Some TPM provider properties (e.g., PCRBanks, firmware hint flags) are not guaranteed to exist on all systems.
    A required value that cannot be read is a drift; the other limits are recorded in Notes.

.EXAMPLE
  PS> .\15-HardwareTPM-Audit.ps1

  Runs with built-in default baseline settings and writes a console summary, the proof JSON file and an event.

.EXAMPLE
  PS> .\15-HardwareTPM-Audit.ps1 -CatalogPath $CatalogPath

  Runs using the specified baseline catalog JSON.

.EXAMPLE
  PS> .\15-HardwareTPM-Audit.ps1 -ConfigPath $ConfigPath

  Runs using the catalog referenced by Hardware.CatalogPath inside the config JSON.

.EXAMPLE
  PS> .\15-HardwareTPM-Audit.ps1 -Strict

  Ends as FAIL on any drift.

.EXAMPLE
  PS> $result = .\15-HardwareTPM-Audit.ps1 -PassThru
  PS> $result.Summary.Drifts

  Integrates the script into a larger automation pipeline without parsing console text.

#>


[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
  [string]$CatalogPath,
  [switch]$Strict,
  [string]$ConfigPath

  ,
  [ValidateSet('Audit', 'Remediate')][string]$Mode = 'Audit',
  [ValidateSet('Console', 'Json', 'Csv', 'None')][string]$OutputFormat = 'Console',
  [string]$OutputPath,
  [switch]$PassThru,
  [switch]$Quiet,
  [switch]$NoColor
)

. (Join-Path $PSScriptRoot '_lib/Bootstrap.ps1')
function Import-HardwareAuditServices {
  Import-Module (Join-Path $script:LibPath 'Output.psm1') -Force
  Import-Module (Join-Path $script:LibPath 'Common.psm1') -Force -DisableNameChecking
  Import-Module (Join-Path $script:LibPath 'Console.psm1') -Force
  Import-Module (Join-Path $script:LibPath 'EventLog.psm1') -Force
  Import-Module (Join-Path $script:LibPath 'Results.psm1') -Force
  Import-Module (Join-Path $script:LibPath 'Validation.psm1') -Force
  Import-Module (Join-Path $script:LibPath 'JsonCatalog.psm1') -Force
  Import-Module (Join-Path $script:LibPath Serialization.psm1) -Force


}
. Import-HardwareAuditServices

Set-StrictMode -Version Latest
function Get-HardwareV2Context {
  param($BoundParameters)
  return Initialize-V2Context -ScriptName '15-HardwareTPM-Audit.ps1' -BoundParameters $BoundParameters `
    -Values @{ Mode = $Mode
    ConfigPath = $ConfigPath
    OutputFormat = $OutputFormat
    OutputPath = $OutputPath
    PassThru = $PassThru
    Strict = $Strict
    Quiet = $Quiet
    NoColor = $NoColor
    DeriveRemediate = $false
  }
}
$script:__V2Context = Get-HardwareV2Context -BoundParameters $PSBoundParameters
if ($script:__V2Context.Quiet) {
  $InformationPreference = 'SilentlyContinue'
  $VerbosePreference = 'SilentlyContinue'
}
$script:NoColor = [bool]$script:__V2Context.NoColor
$ErrorActionPreference = 'Stop'

function Write-HardwareUnsupportedResult {
  param([string]$UnsupportedResult)
  $summary = [pscustomobject]@{
    ComputerName = $env:COMPUTERNAME
    Timestamp = Get-Date
    Mode = $Mode
    Supported = $false
    Notes = @('Skipped: this script is only supported on Windows hosts.')
  }
  $result = Get-V2ResultObject -ScriptName '15-HardwareTPM-Audit.ps1' -Mode $Mode -Result $unsupportedResult -Findings @() -Summary $summary -Metadata @{ UnsupportedHost = $true }
  Write-ResultObject -ResultObject $result -OutputFormat $OutputFormat -OutputPath $OutputPath
  if ($PassThru) {
    $result
  }
}

$isWindowsHost = ($env:OS -eq 'Windows_NT')
if (-not $isWindowsHost) {
  $unsupportedResult = if ($Strict) {
    'FAIL'
  }
  else {
    'WARN'
  }
  Write-HardwareUnsupportedResult -UnsupportedResult $unsupportedResult
  exit (Get-V2ExitCode -Result $unsupportedResult)
}

$script:Findings = Get-FindingsList

. (Join-Path $PSScriptRoot 'internal/15-HardwareTPM-Audit.helpers.ps1')
$runState = New-HardwareRunState -Inputs @{CatalogPath = $CatalogPath
  ConfigPath = $ConfigPath
  Strict = $Strict
}
Invoke-HardwareAudit -RunState $runState

function Get-HardwareResultToken {
  param($RunState)
  $failed = $RunState.errors.Count -gt 0 -or $RunState.fatalComplianceFailure
  return Get-OpenFindingResultToken -Findings @($script:Findings) -Strict:$Strict -Failed:$failed
}

function Write-HardwareV2Result {
  param($RunState, [string]$ResultToken)
  $summary = [pscustomobject]@{
    ComputerName = $env:COMPUTERNAME
    Timestamp = Get-Date
    Drifts = $RunState.drifts.ToArray()
    Errors = $RunState.errors.ToArray()
    FatalComplianceFailure = $RunState.fatalComplianceFailure
    EventSourceSucceeded = $RunState.eventSourceOk
    EventWriteSucceeded = $RunState.eventWriteSucceeded
  }
  $v2Result = Get-V2ResultObject -ScriptName '15-HardwareTPM-Audit.ps1' -Mode $Mode -Result $resultToken -Findings $script:Findings.ToArray() -Summary $summary -Metadata @{}
  Write-ResultObject -ResultObject $v2Result -OutputFormat $OutputFormat -OutputPath $OutputPath
  if ($PassThru) {
    $v2Result
  }
}

# V2 output contract
$resultToken = Get-HardwareResultToken -RunState $RunState
Write-HardwareV2Result -RunState $RunState -ResultToken $resultToken
exit (Get-V2ExitCode -Result $resultToken)
