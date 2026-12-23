#requires -version 5.1
<#
.SYNOPSIS
Audit NTLM / LAN Manager Authentication Level (LmCompatibilityLevel) with quick findings (Windows PowerShell 5.1).

.DESCRIPTION
Reads HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\LmCompatibilityLevel, evaluates it against a minimum level,
creates findings, optionally exports CSV, and prints a console summary.

Design goals:
- Pipeline output: structured objects only (works cleanly with Export-Csv / ConvertTo-Json / Where-Object).
- Console output: display-only formatting via Write-UiLine / Write-Information (never via pipeline strings).

.PARAMETER MinimumLevel
Minimum accepted level (0..5). Default is 3.

.PARAMETER ExportPath
Optional CSV path for the summary. Findings are exported as "<base>_findings.csv" in the same folder.

.PARAMETER ConfigPath
Optional JSON config file path supplied with $ConfigPath.
If present, settings override defaults. A file that is given but cannot be used fails the run.

.JSON (optional)
Supported properties (all optional):
{
  "MinimumLevel": 3,
  "SeverityTooLow": "High",
  "SeverityLmAllowed": "High",
  "SeverityNtlmv1": "Medium",
  "EmitInfoFindings": true,
  "ConsoleMode": "Pretty"   // Pretty|Plain
}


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
Pipeline emits:
- Summary (1 object)
- Findings (0..n objects)
.EXAMPLE
  .\41-NTLM-Audit-Client.ps1

#>


[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
  [ValidateRange(0,5)]
  [int]$MinimumLevel = 3,
  [string]$ExportPath,
  [string]$ConfigPath,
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
Import-Module (Join-Path $script:LibPath 'Common.psm1') -Force -DisableNameChecking
Import-Module (Join-Path $script:LibPath 'Console.psm1') -Force
Import-Module (Join-Path $script:LibPath 'JsonCatalog.psm1') -Force
Import-Module (Join-Path $script:LibPath 'Results.psm1') -Force
Import-Module (Join-Path $script:LibPath 'Validation.psm1') -Force
Import-Module (Join-Path $script:LibPath 'Serialization.psm1') -Force

Set-StrictMode -Version Latest
$script:__V2Context = Initialize-V2Context -ScriptName '41-NTLM-Audit-Client.ps1' -BoundParameters $PSBoundParameters `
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
  $result = Get-V2ResultObject -ScriptName '41-NTLM-Audit-Client.ps1' -Mode $Mode -Result $unsupportedResult -Findings @() -Summary $summary -Metadata @{ UnsupportedHost = $true }
  Write-ResultObject -ResultObject $result -OutputFormat $OutputFormat -OutputPath $OutputPath
  if ($PassThru) { $result }
  exit (Get-V2ExitCode -Result $unsupportedResult)
}

#region Helpers

function Convert-LmCompatibilityLevelToText {
  [CmdletBinding()]
  param([Nullable[int]]$Value)

  if ($null -eq $Value) { return 'Not defined (registry value missing)' }
  $labels = @('Send LM & NTLM responses', 'Send LM & NTLM - use NTLMv2 session security if negotiated', 'Send NTLM responses only', 'Send NTLMv2 responses only', 'Send NTLMv2 responses only. Refuse LM', 'Send NTLMv2 responses only. Refuse LM & NTLM')
  if ($Value -ge 0 -and $Value -lt $labels.Count) { return $labels[[int]$Value] }
  return "Unknown($Value)"
}

function Get-DefaultConfig {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)] [int]$CliMinimumLevel
  )

  # Conservative defaults (safe for most environments; override via parameters/JSON as needed).
  [pscustomobject]@{
    MinimumLevel      = $CliMinimumLevel
    SeverityTooLow    = 'High'
    SeverityLmAllowed = 'High'
    SeverityNtlmv1    = 'Medium'
    EmitInfoFindings  = $true
    ConsoleMode       = 'Pretty' # Pretty|Plain
  }
}

# ConvertFrom-Json returns Int32 in Windows PowerShell and Int64 in PowerShell 7.
function Test-NtlmSetting {
  param([string]$Name, $Value)
  switch -Wildcard ($Name) {
    'MinimumLevel' { return ($Value -is [int] -or $Value -is [long]) -and $Value -in 0..5 }
    'Severity*' { return $Value -in 'Info', 'Low', 'Medium', 'High' }
    'EmitInfoFindings' { return $Value -is [bool] }
    'ConsoleMode' { return $Value -in 'Pretty', 'Plain' }
  }
}

function Read-NtlmConfig {
  param([string]$Path, [int]$CliMinimumLevel)
  $config = Get-DefaultConfig -CliMinimumLevel $CliMinimumLevel
  $user = Read-RequiredJsonFile -Path $Path
  foreach ($name in @($config.PSObject.Properties | ForEach-Object { $_.Name })) {
    $value = Get-OptionalProperty -Object $user -Name $name
    if ($null -eq $value) { continue }
    if (-not (Test-NtlmSetting -Name $name -Value $value)) { throw "Configuration file cannot be used: $name has an unusable value." }
    $config.$name = $value
  }
  return $config
}

#endregion Helpers

#region Audit

# $null when the value is not set; throws when the registry cannot be read.
function Get-LmCompatibilityLevel {
  $item = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -ErrorAction Stop
  $value = Get-OptionalProperty -Object $item -Name 'LmCompatibilityLevel'
  # Windows ignores a wrongly typed value.
  if ($value -is [int]) { return $value }
  return $null
}

function Add-LmInfoFinding {
  param($Findings, [int]$Value)
  if ($Value -ge 3 -and $Value -lt 5) {
    Add-Finding -FindingList $Findings -Code 'NTLM-NTLMv2ClientOnly' -Severity 'Info' -Message `
      ('LmCompatibilityLevel={0} ({1}). Client uses NTLMv2; depending on level, LM/NTLM may still be accepted.' -f $Value, (Convert-LmCompatibilityLevelToText -Value $Value))
  } elseif ($Value -eq 5) {
    Add-Finding -FindingList $Findings -Code 'NTLM-Strictest' -Severity 'Info' -Message `
      'LmCompatibilityLevel=5 is the strictest setting (refuse LM and NTLM). Verify legacy compatibility before enforcing broadly.'
  }
}

function Test-LmCompatibilityLevel {
  param($Findings, [int]$Value, $Config)
  $text = Convert-LmCompatibilityLevelToText -Value $Value
  if ($Value -lt $Config.MinimumLevel) {
    Add-Finding -FindingList $Findings -Code 'NTLM-LmCompatibilityTooLow' -Severity $Config.SeverityTooLow -Message `
      ('LmCompatibilityLevel={0} ({1}) is below MinimumLevel={2}.' -f $Value, $text, $Config.MinimumLevel)
  }
  if ($Value -le 1) {
    Add-Finding -FindingList $Findings -Code 'NTLM-LMAllowed' -Severity $Config.SeverityLmAllowed -Message `
      ('LmCompatibilityLevel={0} ({1}) allows LM/NTLM. Recommended minimum is 3 (NTLMv2 only), if compatible.' -f $Value, $text)
  } elseif ($Value -eq 2) {
    Add-Finding -FindingList $Findings -Code 'NTLM-NTLMv1ClientAuth' -Severity $Config.SeverityNtlmv1 -Message `
      'LmCompatibilityLevel=2 implies NTLMv1 for client auth (Send NTLM response only). Recommended minimum is 3 (NTLMv2), if compatible.'
  } elseif ($Config.EmitInfoFindings) {
    Add-LmInfoFinding -Findings $Findings -Value $Value
  }
}

function Invoke-NtlmCheck {
  param($Findings, $Config)
  try {
    $value = Get-LmCompatibilityLevel
  } catch {
    Add-Finding -FindingList $Findings -Code 'NTLM-QueryFailed' -Severity 'Medium' -Message ("LmCompatibilityLevel could not be checked: {0}" -f $_.Exception.Message)
    return $null
  }
  if ($null -eq $value) {
    Add-Finding -FindingList $Findings -Code 'NTLM-LmCompatibilityNotDefined' -Severity 'Info' -Message `
      'LmCompatibilityLevel is not set (policy not defined). Effective defaults may still apply; validate via GPO/RSOP if needed.'
  } else {
    Test-LmCompatibilityLevel -Findings $Findings -Value $value -Config $Config
  }
  return $value
}

#endregion Audit

#region Output

function Export-NtlmReport {
  param([string]$ExportPath, $Summary, [object[]]$Findings)
  Save-Csv -InputObject @($Summary) -Path $ExportPath
  Save-Csv -InputObject $Findings -Path (($ExportPath -replace '\.[^\\/.]*$', '') + '_findings.csv')
}

function Write-NtlmSummary {
  param($Summary, [object[]]$Findings)
  $lvlValue = if ($null -eq $Summary.LmCompatibilityLevel) { '<not set>' } else { [string]$Summary.LmCompatibilityLevel }
  $customFields = [ordered]@{
    'LmLevel'    = ("{0} ({1})" -f $lvlValue, $Summary.LmCompatibilityText)
    'MinLevel'   = [string]$Summary.MinimumLevel
    'ConfigLoad' = [string]$Summary.ConfigLoaded
  }
  Write-ConsoleSummary -Summary $Summary -Findings (ConvertTo-ArrayList -InputObject $Findings) `
    -Title 'NTLM Audit (LmCompatibilityLevel)' -CustomFields $customFields
}

#endregion Output

function Invoke-NtlmAudit {
  param([string]$ConfigPath, [int]$MinimumLevel, [string]$Mode)
  $findings = Get-FindingsList
  $config = $null
  try {
    $config = Read-NtlmConfig -Path $ConfigPath -CliMinimumLevel $MinimumLevel
  } catch {
    Add-Finding -FindingList $findings -Code 'NTLM-ConfigInvalid' -Severity 'High' -Message ("Nothing was checked. {0}" -f $_.Exception.Message)
  }
  if ($Mode -eq 'Remediate') {
    Add-Finding -FindingList $findings -Code 'NTLM-ModeDowngradeToAudit' -Severity 'Medium' -Message 'Remediate mode is not supported by this script; running in audit behavior.'
  }
  $level = $null
  $text = 'Not checked'
  if ($config) {
    $level = Invoke-NtlmCheck -Findings $findings -Config $config
    $text = Convert-LmCompatibilityLevelToText -Value $level
    $MinimumLevel = $config.MinimumLevel
  }
  $summary = [pscustomobject]@{
    ComputerName         = $env:COMPUTERNAME
    LmCompatibilityLevel = $level
    LmCompatibilityText  = $text
    MinimumLevel         = $MinimumLevel
    FindingsCount        = $findings.Count
    Timestamp            = Get-Date
    # Whether a config file was loaded, without leaking internal paths.
    ConfigLoaded         = [bool]($config -and $ConfigPath)
    ConfigPath           = $(if ([string]::IsNullOrWhiteSpace($ConfigPath)) { $null } else { '[configured path]' })
  }
  [pscustomobject]@{ Findings = $findings; Summary = $summary; Failed = ($null -eq $config) }
}

function Publish-NtlmAudit {
  param($Audit, [string]$ExportPath, [bool]$Quiet)
  if ($ExportPath) { Invoke-ReportExport -FindingList $Audit.Findings -Summary $Audit.Summary -Export { Export-NtlmReport -ExportPath $ExportPath -Summary $Audit.Summary -Findings $Audit.Findings } }
  if (-not $Quiet) { Write-NtlmSummary -Summary $Audit.Summary -Findings $Audit.Findings }
}

$audit = Invoke-NtlmAudit -ConfigPath $ConfigPath -MinimumLevel $MinimumLevel -Mode $Mode
Publish-NtlmAudit -Audit $audit -ExportPath $ExportPath -Quiet ([bool]$Quiet)

# V2 output contract
$resultToken = Get-OpenFindingResultToken -Findings $audit.Findings -Strict:$Strict -Failed:$audit.Failed
$v2Result = Get-V2ResultObject -ScriptName '41-NTLM-Audit-Client.ps1' -Mode $Mode -Result $resultToken -Findings $audit.Findings -Summary $audit.Summary -Metadata @{}
Write-ResultObject -ResultObject $v2Result -OutputFormat $OutputFormat -OutputPath $OutputPath
if ($PassThru) { $v2Result }
exit (Get-V2ExitCode -Result $resultToken)
