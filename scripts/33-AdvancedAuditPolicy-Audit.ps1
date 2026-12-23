#Requires -RunAsAdministrator
#requires -version 5.1
<#
.SYNOPSIS
Audits Advanced Audit Policy (subcategories) via auditpol.exe, detects common misconfigurations,
optionally compares against a desired-state JSON and can remediate.

.DESCRIPTION
- Pipeline output: single structured object (Summary, Findings, ParsedPolicies).
- Console output: formatted blocks via Write-UiLine only.
- Subcategories are compared by GUID and settings by the number in an auditpol backup, so the result does not
  depend on the display language. The backup is written to a new temporary file and removed again.
- Desired policy:
  - Without a file, built-in defaults are used for drift checks only.
  - A file that is named but cannot be used (missing, empty, invalid, unknown setting or subcategory) gives FAIL.
  - Remediate requires a valid JSON file and changes only the subcategories that differ.

.PARAMETER Mode
Audit | Remediate

.PARAMETER DesiredPolicyJson
Path to JSON with desired subcategory settings (category -> subcategory -> 'Success', 'Failure',
'Success and Failure' or 'No Auditing'). -ConfigPath means the same file; naming two different files gives FAIL.

.PARAMETER ExportPath
Optional base path for CSV export. Creates: *_summary.csv, *_findings.csv, *_policies.csv

.PARAMETER ConfigPath
  Same as -DesiredPolicyJson.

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
  None by default.
  When -PassThru is used, emits a PSCustomObject v2 result with Script, Mode, Result, Findings, Summary, and Metadata properties.

.EXAMPLE
  .\33-AdvancedAuditPolicy-Audit.ps1

#>


[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
  [ValidateSet('Audit','Remediate')]
  [string]$Mode = 'Audit',

  [string]$DesiredPolicyJson,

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
Import-Module (Join-Path $script:LibPath 'Output.psm1') -Force
Import-Module (Join-Path $script:LibPath 'Common.psm1') -Force -DisableNameChecking
Import-Module (Join-Path $script:LibPath 'Console.psm1') -Force
Import-Module (Join-Path $script:LibPath 'Results.psm1') -Force
Import-Module (Join-Path $script:LibPath 'External.psm1') -Force -DisableNameChecking
Import-Module (Join-Path $script:LibPath 'Validation.psm1') -Force
Import-Module (Join-Path $script:LibPath 'JsonCatalog.psm1') -Force
Import-Module (Join-Path $script:LibPath Serialization.psm1) -Force


Set-StrictMode -Version Latest
$script:__V2Context = Initialize-V2Context -ScriptName '33-AdvancedAuditPolicy-Audit.ps1' -BoundParameters $PSBoundParameters `
  -Values @{ Mode = $Mode; ConfigPath = $ConfigPath; OutputFormat = $OutputFormat; OutputPath = $OutputPath; PassThru = $PassThru; Strict = $Strict; Quiet = $Quiet; NoColor = $NoColor; DeriveRemediate = $false }
if ($script:__V2Context.Quiet) { $InformationPreference = 'SilentlyContinue'; $VerbosePreference = 'SilentlyContinue' }
$script:NoColor = [bool]$script:__V2Context.NoColor
$ErrorActionPreference = 'Stop'

function Get-AuditPolicyUnsupportedResult {
  param([Parameter(Mandatory)][string]$Mode, [switch]$Strict)

  $summary = [pscustomobject]@{
    ComputerName = $env:COMPUTERNAME
    Timestamp    = Get-Date
    Mode         = $Mode
    Supported    = $false
    Notes        = @('Skipped: this script is only supported on Windows hosts.')
  }
  $resultToken = if ($Strict) { 'FAIL' } else { 'WARN' }
  return Get-V2ResultObject -ScriptName '33-AdvancedAuditPolicy-Audit.ps1' -Mode $Mode -Result $resultToken -Findings @() -Summary $summary -Metadata @{ UnsupportedHost = $true }
}

if ($env:OS -ne 'Windows_NT') {
  $unsupported = Get-AuditPolicyUnsupportedResult -Mode $Mode -Strict:$Strict
  Write-ResultObject -ResultObject $unsupported -OutputFormat $OutputFormat -OutputPath $OutputPath
  if ($PassThru) { $unsupported }
  exit (Get-V2ExitCode -Result $unsupported.Result)
}

. (Join-Path $PSScriptRoot 'internal/33-AdvancedAuditPolicy-Audit.evidence.ps1')
. (Join-Path $PSScriptRoot 'internal/33-AdvancedAuditPolicy-Audit.policy.ps1')

# -------------------- Console UI (Write-ConsoleSummary / Get-SeverityColor from lib/Console.psm1) --------------------

function Write-FindingsConsole {
  param([Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[object]]$Findings)

  Write-DecorativeRule -Title ("Findings ({0})" -f $Findings.Count)

  if ($Findings.Count -eq 0) {
    Write-UiLine 'No findings.' -ForegroundColor Green
    return
  }

  foreach ($sev in @('Critical','High','Medium','Low','Info')) {
    $items = @($Findings | Where-Object { $_.Severity -eq $sev })
    if ($items.Count -eq 0) { continue }

    $color = Get-SeverityColor -Severity $sev
    Write-UiLine ("{0} ({1})" -f $sev.ToUpperInvariant(), $items.Count) -ForegroundColor $color

    foreach ($f in $items) {
      Write-UiLine ("  [{0}] {1}" -f $f.Code, $f.Message) -ForegroundColor $color
    }

    Write-UiLine ''
  }
}

# -------------------- Main --------------------

function Read-AuditPolicyInput {
  param(
    [AllowNull()][AllowEmptyString()][string]$Path,
    [AllowNull()][AllowEmptyString()][string]$CommonPath,
    [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[object]]$Findings
  )

  try {
    return Import-DesiredAuditPolicy -Path $Path -CommonPath $CommonPath
  } catch {
    Add-Finding -FindingList $Findings -Code 'AUD-DesiredPolicyUnusable' -Severity 'High' -Message $_.Exception.Message
    return [pscustomobject]@{ Source = 'Unusable'; Entries = @(); Error = $_.Exception.Message }
  }
}

function Read-AuditPolicyState {
  param([Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[object]]$Findings)

  try {
    return Get-AuditPolicyEvidence
  } catch {
    Add-Finding -FindingList $Findings -Code 'AUD-EvidenceIncomplete' -Severity 'High' -Message ("Audit policy evidence is incomplete: {0}" -f $_.Exception.Message)
    Add-Finding -FindingList $Findings -Code 'AUD-ParserEmpty' -Severity 'High' -Message 'Parsed 0 audit policies.'
  }
}

function Write-AuditPolicySummary {
  param(
    [Parameter(Mandatory)]$Summary,
    [Parameter(Mandatory)]$Desired,
    [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[object]]$Findings
  )

  $customFields = [ordered]@{
    'Mode'          = $Summary.Mode
    'Parsed'        = [string]$Summary.PoliciesParsed
    'DesiredPolicy' = $Desired.Source
  }
  if ($Desired.Error) { $customFields['PolicyError'] = $Desired.Error }
  Write-ConsoleSummary -Summary $Summary -Findings (ConvertTo-ArrayList -InputObject $Findings) `
    -Title 'Advanced Audit Policy - Summary' `
    -CustomFields $customFields
  Write-FindingsConsole -Findings $Findings
}

# Changes only what differs, and reads every change back. Returns the latest policy.
function Invoke-AuditPolicyRemediation {
  param(
    [Parameter(Mandatory)]$Desired,
    [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Policies,
    [Parameter(Mandatory)]$Cmdlet,
    [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[object]]$Findings
  )

  if (-not (Test-AuditRemediationAllowed -Desired $Desired -Policies $Policies -Findings $Findings)) { return $Policies }
  $changed = @(foreach ($drift in @($Findings | Where-Object { $_.Code -eq 'AUD-Drift' })) {
      if (Set-DesiredAuditSubcategory -Drift $drift -Cmdlet $Cmdlet -Findings $Findings) { $drift }
    })
  if ($changed.Count -eq 0) { return $Policies }
  $after = @(Confirm-DesiredAuditPolicy -Changed $changed -Findings $Findings)
  if ($after.Count -eq 0) { return $Policies }
  return $after
}

# Any of these findings means that the run failed, not only that the machine differs.
function Test-AuditPolicyRunFailed {
  param([Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[object]]$Findings)

  $codes = @('AUD-EvidenceIncomplete', 'AUD-DesiredPolicyUnusable', 'AuditPol-IncompletePrecondition', 'AuditPol-NoDesiredPolicy',
    'AuditPol-SetFailed', 'AuditPol-PostconditionFailed', 'AUD-PostRemediationEvidenceIncomplete')
  return [bool](@($Findings | Where-Object { $codes -contains $_.Code }).Count)
}

function Invoke-AuditPolicyAudit {
  param(
    [Parameter(Mandatory)][System.Collections.IDictionary]$Bound,
    [Parameter(Mandatory)][string]$Mode,
    [Parameter(Mandatory)]$Cmdlet,
    [switch]$Strict
  )

  $findings = Get-FindingsList
  $desired = Read-AuditPolicyInput -Path ([string]$Bound['DesiredPolicyJson']) -CommonPath ([string]$Bound['ConfigPath']) -Findings $findings
  $policies = @(Read-AuditPolicyState -Findings $findings)
  if ($policies.Count -gt 0) {
    Add-BasicAuditFinding -Policies $policies -Findings $findings
    Resolve-DesiredAuditEntry -Entries $desired.Entries -Policies $policies -Findings $findings
    Add-AuditDriftFinding -Entries $desired.Entries -Policies $policies -Findings $findings
  }
  if ($desired.Source -eq 'Default') {
    Add-Finding -FindingList $findings -Code 'AUD-DesiredPolicyDefault' -Severity 'Info' -Message 'No DesiredPolicyJson provided; using built-in defaults for drift checks.'
  }
  if ($Mode -eq 'Remediate') {
    $policies = @(Invoke-AuditPolicyRemediation -Desired $desired -Policies $policies -Cmdlet $Cmdlet -Findings $findings)
  }

  $summary = [pscustomobject]@{
    ComputerName   = [string]$env:COMPUTERNAME
    Mode           = [string]$Mode
    PoliciesParsed = [int]$policies.Count
    FindingsCount  = [int]$findings.Count
    Timestamp      = [datetime](Get-Date)
    DesiredPolicy  = [string]$desired.Source
  }
  if ($Bound['ExportPath']) {
    Invoke-ReportExport -FindingList $findings -Summary $summary -Export {
      Save-CsvSet -Path $Bound['ExportPath'] -Table ([ordered]@{ summary = $summary; findings = $findings.ToArray(); policies = $policies })
    }
  }
  if (-not $Bound['Quiet']) { Write-AuditPolicySummary -Summary $summary -Desired $desired -Findings $findings }

  # V2 output contract
  $resultToken = Get-OpenFindingResultToken -Findings $findings -Strict:$Strict -Failed:(Test-AuditPolicyRunFailed -Findings $findings)
  return Get-V2ResultObject -ScriptName '33-AdvancedAuditPolicy-Audit.ps1' -Mode $Mode -Result $resultToken -Findings (ConvertTo-ObjectArray -InputObject $findings) -Summary $summary -Metadata @{ ParsedPolicies = $policies }
}

Require-Admin
$null = Ensure-Exe -Name 'auditpol.exe'
$v2Result = Invoke-AuditPolicyAudit -Bound $PSBoundParameters -Mode $Mode -Cmdlet $PSCmdlet -Strict:$Strict
Write-ResultObject -ResultObject $v2Result -OutputFormat $OutputFormat -OutputPath $OutputPath
if ($PassThru) { $v2Result }
$resultToken = $v2Result.Result
exit (Get-V2ExitCode -Result $resultToken)
