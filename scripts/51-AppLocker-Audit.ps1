#requires -version 5.1
<#
.SYNOPSIS
Audit AppLocker policy enforcement and rule coverage on Windows endpoints.

.DESCRIPTION
Reads the effective AppLocker policy as XML, checks enforcement mode for each rule
collection (Exe, Script, MSI, DLL, Packaged), detects audit-only vs. enforced rules,
and verifies the Application Identity
service (AppIDSvc) required for enforcement is running.

Findings:
- FAIL if AppIDSvc is stopped and AppLocker rules exist.
- FAIL if all rule collections are in AuditOnly mode (not enforced).
- FAIL if the Exe collection is not configured (WARN for the other collections).
- WARN if the policy or the service could not be queried.
- WARN if a collection with rules is in AuditOnly mode.
- INFO when enforcement is confirmed for a collection.

Pipeline output: structured objects only.
Console output: Write-UiLine / Write-Information only.

.PARAMETER Mode
Audit mode.

.PARAMETER ConfigPath
Path to JSON configuration file.

.PARAMETER OutputFormat
Console, Json, Csv, or None.

.PARAMETER OutputPath
Path for Json/Csv output.

.PARAMETER PassThru
Emit standardized v2 result object.

.PARAMETER Strict
Treat warnings as failures.

.PARAMETER Quiet
Suppress console output.

.PARAMETER NoColor
Disable colored output.

.OUTPUTS
None by default.
When -PassThru is used, emits a PSCustomObject v2 result with ScriptName, Mode,
Result, Findings, Summary, and Metadata properties.

.EXAMPLE
.\scripts\51-AppLocker-Audit.ps1

.EXAMPLE
.\scripts\51-AppLocker-Audit.ps1 -OutputFormat Json -OutputPath .\reports\applocker.json -PassThru
#>

[CmdletBinding()]
param(
  [ValidateSet('Audit')]
  [string]$Mode = 'Audit',

  [string]$ConfigPath,

  [ValidateSet('Console','Json','Csv','None')]
  [string]$OutputFormat = 'Console',

  [string]$OutputPath,

  [switch]$PassThru,

  [switch]$Strict,

  [switch]$Quiet,

  [switch]$NoColor
)

. (Join-Path $PSScriptRoot '_lib/Bootstrap.ps1')
function Initialize-Capability51Runtime {
  param($EntryBoundParameters)
  $RunState = @{

  }
Import-Module (Join-Path $script:LibPath 'Output.psm1')        -Force
Import-Module (Join-Path $script:LibPath 'Common.psm1') -Force -DisableNameChecking
Import-Module (Join-Path $script:LibPath 'Console.psm1')       -Force
Import-Module (Join-Path $script:LibPath 'Results.psm1')       -Force
Import-Module (Join-Path $script:LibPath 'Serialization.psm1') -Force

Set-StrictMode -Version Latest
$script:__V2Context = Initialize-V2Context -ScriptName '51-AppLocker-Audit.ps1' -BoundParameters $EntryBoundParameters `
  -Values @{ Mode = $Mode; ConfigPath = $ConfigPath; OutputFormat = $OutputFormat; OutputPath = $OutputPath; PassThru = $PassThru; Strict = $Strict; Quiet = $Quiet; NoColor = $NoColor; DeriveRemediate = $false }
if ($script:__V2Context.Quiet) { $InformationPreference = 'SilentlyContinue'; $VerbosePreference = 'SilentlyContinue' }
$script:NoColor = [bool]$script:__V2Context.NoColor
$ErrorActionPreference = 'Stop'

$RunState.isWindowsHost = ($env:OS -eq 'Windows_NT')
  $script:RunState = $RunState
}

. Initialize-Capability51Runtime -EntryBoundParameters $PSBoundParameters
if (-not $RunState.isWindowsHost) {
  $RunState.summary = [pscustomobject]@{
    ComputerName = $env:COMPUTERNAME
    Timestamp    = Get-Date
    Mode         = $Mode
    Supported    = $false
    Notes        = @('Skipped: this script is only supported on Windows hosts.')
  }
  $unsupportedResult = if ($Strict) { 'FAIL' } else { 'WARN' }
  $result = Get-V2ResultObject -ScriptName '51-AppLocker-Audit.ps1' -Mode $Mode -Result $unsupportedResult -Findings @() `
    -Summary $RunState.summary -Metadata @{ UnsupportedHost = $true }
  Write-ResultObject -ResultObject $result -OutputFormat $OutputFormat -OutputPath $OutputPath
  if ($PassThru) { $result }
  exit (Get-V2ExitCode -Result $unsupportedResult)
}

# ----------------------------
# Constants
# ----------------------------

function Initialize-AppLockerCatalog {
  param()
$script:Collections      = @('Exe', 'Msi', 'Script', 'Dll', 'Appx')
}
. Initialize-AppLockerCatalog

# ----------------------------
# Helpers
# ----------------------------

function Get-AppLockerEffectivePolicy {
  # The effective policy as XML also covers local and MDM policies. $null when it cannot be read.
  if (-not (Get-Command -Name Get-AppLockerPolicy -ErrorAction SilentlyContinue)) {
    Add-Finding -FindingList $script:Findings -Code 'APPLOCK-Unavailable' -Severity 'Medium' `
      -Message 'AppLocker could not be checked: Get-AppLockerPolicy is not available in this session.'
    return $null
  }
  try {
    $policy = [xml][string](Get-AppLockerPolicy -Effective -Xml -ErrorAction Stop)
    if (-not $policy.SelectSingleNode('/AppLockerPolicy')) { throw 'No AppLocker policy document was returned.' }
    return $policy
  } catch {
    Add-Finding -FindingList $script:Findings -Code 'APPLOCK-PolicyQueryFailed' -Severity 'Medium' `
      -Message ("The effective AppLocker policy could not be checked: {0}" -f $_.Exception.Message)
    return $null
  }
}

function Get-AppLockerCollectionState {
  <#
  .SYNOPSIS
  Reads rule count and enforcement of one rule collection from the effective policy.
  Mode: 'Enforced', 'AuditOnly', 'NotConfigured'
  #>
  param([xml]$Policy, [string]$Collection)

  $node = $Policy.SelectSingleNode("/AppLockerPolicy/RuleCollection[@Type='$Collection']")
  $enforcement = 'NotConfigured'
  $rules = 0
  if ($null -ne $node) {
    $rules = @($node.ChildNodes | Where-Object { $_.LocalName -like '*Rule' }).Count
    $enforcement = $node.GetAttribute('EnforcementMode')
  }
  [pscustomobject]@{ Collection = $Collection; Mode = (ConvertTo-AppLockerMode -Value $enforcement -RuleCount $rules); RuleCount = $rules }
}

function ConvertTo-AppLockerMode {
  param([string]$Value, [int]$RuleCount)

  # Without a rule, every file of the type may run, whatever the setting says.
  if ($Value -eq 'Enabled' -and $RuleCount -eq 0) { return 'NotConfigured' }
  switch ($Value) {
    'Enabled' { return 'Enforced' }
    'AuditOnly' { return 'AuditOnly' }
    # A collection with rules and no setting is enforced by default.
    { $_ -in '', 'NotConfigured' } { if ($RuleCount -gt 0) { return 'Enforced' } else { return 'NotConfigured' } }
  }
  return "Unknown($Value)"
}

function Add-AppLockerCollectionFinding {
  param($Status)

  $col = $Status.Collection
  switch ($Status.Mode) {
    'Enforced' {
      Add-Finding -FindingList $script:Findings -Code "APPLOCK-$col-Enforced" -Severity 'Info' `
        -Message ("{0} collection is enforced ({1} rules)." -f $col, $Status.RuleCount)
    }
    'AuditOnly' {
      $severity = if ($Status.RuleCount -gt 0) { 'Medium' } else { 'Low' }
      Add-Finding -FindingList $script:Findings -Code "APPLOCK-$col-AuditOnly" -Severity $severity `
        -Message ("{0} collection is in AuditOnly mode ({1} rules). Rules are not enforced." -f $col, $Status.RuleCount)
    }
    'NotConfigured' {
      if ($col -eq 'Exe') {
        # Exe enforcement is most critical
        Add-Finding -FindingList $script:Findings -Code "APPLOCK-$col-NotConfigured" -Severity 'High' `
          -Message 'Exe rule collection has no rules in force. Executable allow-listing is not active.'
      } else {
        Add-Finding -FindingList $script:Findings -Code "APPLOCK-$col-NotConfigured" -Severity 'Low' `
          -Message ("{0} rule collection has no rules in force." -f $col)
      }
    }
    default {
      Add-Finding -FindingList $script:Findings -Code "APPLOCK-$col-UnknownMode" -Severity 'Medium' `
        -Message ("{0} collection has an unknown enforcement mode: {1}." -f $col, $Status.Mode)
    }
  }
}

# ----------------------------
# Main
# ----------------------------

function Invoke-Capability51MainPhase01 {
  param([hashtable]$RunState)
  $script:Findings = Get-FindingsList
  if ($ConfigPath) {
    Add-Finding -FindingList $script:Findings -Code 'APPLOCK-ConfigPathIgnored' -Severity 'Medium' `
      -Message 'This audit reads no configuration file; -ConfigPath was ignored.'
  }

  $RunState.appIdSvcStatus       = 'Unknown'
  $RunState.appLockerConfigured  = $null
  $RunState.collectionStatus     = @{}
  $RunState.enforceCount         = 0
  $RunState.auditOnlyCount       = 0
  $RunState.totalRuleCount       = 0

  # 1. Check Application Identity service (AppIDSvc)
  try {
    $svc = Get-Service -Name 'AppIDSvc' -ErrorAction Stop
    $RunState.appIdSvcStatus = $svc.Status.ToString()
  } catch {
    if ($_.FullyQualifiedErrorId -like 'NoServiceFoundForGivenName*') {
      $RunState.appIdSvcStatus = 'NotFound'
    } else {
      Add-Finding -FindingList $script:Findings -Code 'APPLOCK-AppIDSvcQueryFailed' -Severity 'Medium' `
        -Message ("The Application Identity service could not be checked: {0}" -f $_.Exception.Message)
    }
  }
}
function Add-AppLockerEnforcementFindings {
  param([hashtable]$RunState)

  if ($RunState.appIdSvcStatus -notin 'Running', 'Unknown' -and $RunState.totalRuleCount -gt 0) {
    Add-Finding -FindingList $script:Findings -Code 'APPLOCK-AppIDSvcStopped' -Severity 'High' `
      -Message ("AppLocker rules exist but Application Identity service is {0}. Rules cannot be enforced." -f $RunState.appIdSvcStatus)
  }

  # All configured collections are AuditOnly, so no collection is enforced.
  if ($RunState.enforceCount -eq 0 -and $RunState.auditOnlyCount -gt 0) {
    Add-Finding -FindingList $script:Findings -Code 'APPLOCK-AllAuditOnly' -Severity 'High' `
      -Message 'All configured AppLocker rule collections are in AuditOnly mode. No executable policy is enforced.'
  }
}

function Invoke-Capability51MainPhase02 {
  param([hashtable]$RunState)
  $policy = Get-AppLockerEffectivePolicy
  if ($null -eq $policy) { return }

  # 2. Enforcement per collection
  foreach ($col in $script:Collections) {
    $RunState.collectionStatus[$col] = Get-AppLockerCollectionState -Policy $policy -Collection $col
  }
  $states = @($RunState.collectionStatus.Values)
  $RunState.totalRuleCount = [int]($states | Measure-Object -Property RuleCount -Sum).Sum
  $RunState.enforceCount = @($states | Where-Object { $_.Mode -eq 'Enforced' }).Count
  $RunState.auditOnlyCount = @($states | Where-Object { $_.Mode -eq 'AuditOnly' }).Count
  $RunState.appLockerConfigured = @($states | Where-Object { $_.Mode -ne 'NotConfigured' }).Count -gt 0
  if (-not $RunState.appLockerConfigured) {
    Add-Finding -FindingList $script:Findings -Code 'APPLOCK-NotConfigured' -Severity 'Medium' `
      -Message 'The effective policy holds no AppLocker rules. No AppLocker policy is configured on this device.'
    return
  }
  foreach ($col in $script:Collections) { Add-AppLockerCollectionFinding -Status $RunState.collectionStatus[$col] }
  Add-AppLockerEnforcementFindings -RunState $RunState
}
function Invoke-Capability51MainPhase03 {
  param([hashtable]$RunState)
  $Findings = @($script:Findings.ToArray())
  $findingsCount = @($Findings).Count

  $RunState.summary = [pscustomobject]@{
    ComputerName         = $env:COMPUTERNAME
    Timestamp            = Get-Date
    Mode                 = $Mode
    AppLockerConfigured  = $RunState.appLockerConfigured
    AppIDSvcStatus       = $RunState.appIdSvcStatus
    TotalRuleCount       = $RunState.totalRuleCount
    EnforcedCollections  = $RunState.enforceCount
    AuditOnlyCollections = $RunState.auditOnlyCount
    FindingsCount        = $findingsCount
  }

  if (-not $Quiet -and $OutputFormat -eq 'Console') {
    Write-Section -Title 'AppLocker Audit'
    Write-KeyValue -Key 'AppLockerConfigured'  -Value ([string]$RunState.appLockerConfigured)
    Write-KeyValue -Key 'AppIDSvcStatus'       -Value $RunState.appIdSvcStatus
    Write-KeyValue -Key 'TotalRuleCount'       -Value ([string]$RunState.totalRuleCount)
    Write-KeyValue -Key 'EnforcedCollections'  -Value ([string]$RunState.enforceCount)
    Write-KeyValue -Key 'AuditOnlyCollections' -Value ([string]$RunState.auditOnlyCount)
    Write-KeyValue -Key 'Findings'             -Value ([string]$findingsCount)
  }
}
function Invoke-Capability51Main {
  param([hashtable]$RunState)
  . Invoke-Capability51MainPhase01 -RunState $RunState
  . Invoke-Capability51MainPhase02 -RunState $RunState
  . Invoke-Capability51MainPhase03 -RunState $RunState
}
. Invoke-Capability51Main -RunState $RunState
$resultToken = Get-OpenFindingResultToken -Findings $Findings -Strict:$Strict -Failed:([bool]($Findings | Where-Object { $_.Severity -eq 'High' }))
$v2Result = Get-V2ResultObject -ScriptName '51-AppLocker-Audit.ps1' -Mode $Mode `
  -Result $resultToken -Findings $Findings -Summary $RunState.summary `
  -Metadata @{ CollectionStatus = $RunState.collectionStatus }

Write-ResultObject -ResultObject $v2Result -OutputFormat $OutputFormat -OutputPath $OutputPath
if ($PassThru) { $v2Result }
exit (Get-V2ExitCode -Result $resultToken)
