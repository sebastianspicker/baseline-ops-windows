#requires -version 5.1
<#
.SYNOPSIS
Audit device identity (hostname, domain/workgroup, domain role, OS base data).

.DESCRIPTION
Pipeline: emits exactly one structured object (no strings, no formatting objects).
Console: prints a human-readable summary using Write-UiLine only (not the pipeline).
This script only audits. -Mode Remediate changes nothing and adds the finding JOIN-ModeDowngradeToAudit.

.PARAMETER ExpectedDomain
Optional. If provided (or loaded from JSON), deviations are reported as findings.

.PARAMETER ExportPath
Optional explicit destination for exporting the Summary to CSV. JSON ExportPath is ignored.

.PARAMETER ConfigPath
Optional JSON configuration file with ExpectedDomain. A file that is given but cannot be used (missing, empty,
invalid, wrong type) gives the result FAIL.

.PARAMETER NoConsoleSummary
Suppress the console summary output.


.PARAMETER Mode
  'Audit' or 'Remediate'. This script only audits.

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
With -PassThru: the v2 result object with Summary and Findings.
.EXAMPLE
  .\28-Join-Identity-Audit.ps1

#>

[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
  [string]$ExpectedDomain,
  [string]$ExportPath,
  [string]$ConfigPath,
  [switch]$NoConsoleSummary

,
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
Import-Module (Join-Path $script:LibPath 'Results.psm1') -Force
Import-Module (Join-Path $script:LibPath 'Common.psm1') -Force -DisableNameChecking
Import-Module (Join-Path $script:LibPath Serialization.psm1) -Force
Import-Module (Join-Path $script:LibPath 'Validation.psm1')
Import-Module (Join-Path $script:LibPath 'JsonCatalog.psm1') -Force

Set-StrictMode -Version Latest
$script:__V2Context = Initialize-V2Context -ScriptName '28-Join-Identity-Audit.ps1' -BoundParameters $PSBoundParameters `
  -Values @{ Mode = $Mode; ConfigPath = $ConfigPath; OutputFormat = $OutputFormat; OutputPath = $OutputPath; PassThru = $PassThru; Strict = $Strict; Quiet = $Quiet; NoColor = $NoColor; DeriveRemediate = $false }
if ($script:__V2Context.Quiet) { $InformationPreference = 'SilentlyContinue'; $VerbosePreference = 'SilentlyContinue' }
$script:NoColor = [bool]$script:__V2Context.NoColor
$ErrorActionPreference = 'Stop'

$isWindowsHost = ($env:OS -eq 'Windows_NT')
if (-not $isWindowsHost) {
  $summary = [pscustomobject]@{
    ComputerName = $env:COMPUTERNAME
    Timestamp    = Get-Date
    Mode         = $Mode
    Supported    = $false
    Notes        = @('Skipped: this script is only supported on Windows hosts.')
  }
  $unsupportedResult = if ($Strict) { 'FAIL' } else { 'WARN' }
  $result = Get-V2ResultObject -ScriptName '28-Join-Identity-Audit.ps1' -Mode $Mode -Result $unsupportedResult -Findings @() -Summary $summary -Metadata @{ UnsupportedHost = $true }
  Write-ResultObject -ResultObject $result -OutputFormat $OutputFormat -OutputPath $OutputPath
  if ($PassThru) { $result }
  exit (Get-V2ExitCode -Result $unsupportedResult)
}

function Get-StringOrNull {
  [CmdletBinding()]
  param([AllowNull()][object]$Value)

  $s = [string]$Value
  if ([string]::IsNullOrWhiteSpace($s)) { return $null }
  $s
}

function Resolve-DomainRoleText {
  [CmdletBinding()]
  param([AllowNull()][Nullable[int]]$DomainRole)

  if ($null -eq $DomainRole) { return $null }
  $roles = @('Standalone_Workstation', 'Member_Workstation', 'Standalone_Server', 'Member_Server', 'Backup_Domain_Controller', 'Primary_Domain_Controller')
  if ($DomainRole -ge 0 -and $DomainRole -lt $roles.Count) { return $roles[[int]$DomainRole] }
  return "Unknown($DomainRole)"
}

# Throws when the given file or one of its values cannot be used.
function Import-JoinSettings {
  param([AllowNull()][AllowEmptyString()][string]$Path)

  $json = Read-RequiredJsonFile -Path $Path
  $expected = Get-OptionalProperty -Object $json -Name 'ExpectedDomain'
  if ($null -ne $expected -and $expected -isnot [string]) { throw 'ExpectedDomain in the configuration file must be a string.' }
  [pscustomobject]@{
    ExpectedDomain = Get-StringOrNull $expected
    ExportPath     = Get-OptionalProperty -Object $json -Name 'ExportPath'
  }
}

# Parameters win over the configuration file; the file never chooses the export destination.
function Get-JoinEffectiveSettings {
  param([Parameter(Mandatory)][System.Collections.IDictionary]$Bound, [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[object]]$Findings)

  $path = [string]$Bound['ConfigPath']
  $effective = [pscustomobject]@{ ExpectedDomain = $null; ExportPath = $null; ConfigPathUsed = $path; ConfigLoaded = $false; ConfigUsable = $true }
  $configuredExportPath = $null
  try {
    $config = Import-JoinSettings -Path $path
    $effective.ExpectedDomain = $config.ExpectedDomain
    $configuredExportPath = $config.ExportPath
    $effective.ConfigLoaded = -not [string]::IsNullOrWhiteSpace($path)
  } catch {
    $effective.ConfigUsable = $false
    Add-Finding -FindingList $Findings -Code 'CONFIG-JsonInvalid' -Severity 'High' -Message $_.Exception.Message -TimestampLocal
  }
  $effective.ExportPath = Resolve-OperatorControlledOutputPath -ExplicitPath (Get-StringOrNull $Bound['ExportPath']) `
    -DefaultPath $null -ConfiguredPath $configuredExportPath -SettingName 'ExportPath'
  $expected = Get-StringOrNull $Bound['ExpectedDomain']
  if ($expected) { $effective.ExpectedDomain = $expected }
  return $effective
}

function Get-JoinComputerInfo {
  param([Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[object]]$Findings)

  try {
    return Get-ComputerInfo -Property CsName, CsDomain, CsWorkgroup, CsDomainRole, CsDNSHostName, `
      OsName, OsVersion, OsBuildNumber, WindowsProductName, WindowsVersion, TimeZone -ErrorAction Stop
  } catch {
    Add-Finding -FindingList $Findings -Code 'DATA-GetComputerInfo-Failed' -Severity 'High' -Message ("Get-ComputerInfo failed: {0}" -f $_.Exception.Message) -TimestampLocal
  }
}

function Get-JoinComputerSystem {
  param([Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[object]]$Findings)

  try {
    return Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
  } catch {
    Add-Finding -FindingList $Findings -Code 'DATA-CIM-Win32_ComputerSystem-Failed' -Severity 'High' -Message ("Get-CimInstance Win32_ComputerSystem failed: {0}" -f $_.Exception.Message) -TimestampLocal
  }
}

function Add-JoinDomainFindings {
  param([AllowNull()]$ComputerSystem, [Parameter(Mandatory)][string]$ExpectedDomain, [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[object]]$Findings)

  if (-not $ComputerSystem) {
    Add-Finding -FindingList $Findings -Code 'JOIN-Unknown' -Severity 'Medium' -Message 'Domain join status could not be determined (Win32_ComputerSystem not available).' -TimestampLocal
  } elseif ((Get-OptionalProperty -Object $ComputerSystem -Name 'PartOfDomain') -ne $true) {
    Add-Finding -FindingList $Findings -Code 'JOIN-NotDomainJoined' -Severity 'High' -Message 'System is not domain-joined (PartOfDomain is False/Null).' -TimestampLocal
  } else {
    Add-JoinDomainNameFinding -Domain ([string](Get-OptionalProperty -Object $ComputerSystem -Name 'Domain')) -ExpectedDomain $ExpectedDomain -Findings $Findings
  }
}

function Add-JoinDomainNameFinding {
  param([AllowEmptyString()][string]$Domain, [Parameter(Mandatory)][string]$ExpectedDomain, [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[object]]$Findings)

  if ([string]::IsNullOrWhiteSpace($Domain)) {
    Add-Finding -FindingList $Findings -Code 'JOIN-DomainEmpty' -Severity 'Medium' -Message 'PartOfDomain=True but Domain is empty/whitespace (unexpected).' -TimestampLocal
  } elseif ($Domain -ne $ExpectedDomain) {
    Add-Finding -FindingList $Findings -Code 'JOIN-DomainMismatch' -Severity 'High' -Message ("Domain='{0}' differs from ExpectedDomain='{1}'." -f $Domain, $ExpectedDomain) -TimestampLocal
  }
}

function Get-JoinProperty {
  param([AllowNull()]$Object, [string]$Name, [AllowNull()]$Default = $null, [switch]$Raw)
  if (-not $Object) { return $Default }
  $value = Get-OptionalProperty -Object $Object -Name $Name
  if ($Raw) { return $value }
  return Get-StringOrNull $value
}

function Get-JoinDomain {
  param([AllowNull()]$ComputerSystem, [AllowNull()]$ComputerInfo)
  if ($ComputerSystem) { return Get-JoinProperty -Object $ComputerSystem -Name 'Domain' }
  return Get-JoinProperty -Object $ComputerInfo -Name 'CsDomain'
}

function Get-JoinSummary {
  param([AllowNull()]$ComputerInfo, [AllowNull()]$ComputerSystem, [Parameter(Mandatory)]$Settings)

  $role = Get-JoinProperty -Object $ComputerSystem -Name 'DomainRole' -Raw
  if ($null -ne $role) { $role = [int]$role }
  [pscustomobject]@{
    ComputerName   = Get-JoinProperty -Object $ComputerInfo -Name 'CsName' -Default $env:COMPUTERNAME
    DNSHostName    = Get-JoinProperty -Object $ComputerInfo -Name 'CsDNSHostName'

    Domain         = Get-JoinDomain -ComputerSystem $ComputerSystem -ComputerInfo $ComputerInfo
    Workgroup      = Get-JoinProperty -Object $ComputerInfo -Name 'CsWorkgroup'
    PartOfDomain   = Get-JoinProperty -Object $ComputerSystem -Name 'PartOfDomain'

    DomainRole     = $role
    DomainRoleText = Resolve-DomainRoleText -DomainRole $role

    OSName         = Get-JoinProperty -Object $ComputerInfo -Name 'OsName'
    OSVersion      = Get-JoinProperty -Object $ComputerInfo -Name 'OsVersion'
    OSBuildNumber  = Get-JoinProperty -Object $ComputerInfo -Name 'OsBuildNumber'
    WindowsProduct = Get-JoinProperty -Object $ComputerInfo -Name 'WindowsProductName'
    WindowsVersion = Get-JoinProperty -Object $ComputerInfo -Name 'WindowsVersion'
    TimeZone       = Get-JoinProperty -Object $ComputerInfo -Name 'TimeZone' -Raw

    ExpectedDomain = $Settings.ExpectedDomain
    ExportPath     = $Settings.ExportPath

    FindingsCount  = 0
    Timestamp      = Get-Date
  }
}

function Write-JoinIdentityLines {
  param([Parameter(Mandatory)]$Summary)

  Write-KeyValue -Key 'Computer' -Value $Summary.ComputerName -ValueColor 'Cyan'
  Write-KeyValue -Key 'DNS'      -Value $Summary.DNSHostName -ValueColor 'Gray'

  $domainColor = if ($Summary.PartOfDomain -eq $true) { 'Green' } else { 'Yellow' }
  $domainDisplay = if ([string]::IsNullOrWhiteSpace($Summary.Domain)) { '<none>' } else { $Summary.Domain }
  Write-KeyValue -Key 'Domain' -Value $domainDisplay -ValueColor $domainColor

  Write-KeyValue -Key 'Workgroup' -Value $Summary.Workgroup -ValueColor 'Gray'
  Write-KeyValue -Key 'Role'      -Value $Summary.DomainRoleText -ValueColor 'Gray'
  Write-KeyValue -Key 'OS'        -Value $Summary.WindowsProduct -ValueColor 'Gray'
  Write-KeyValue -Key 'Build'     -Value ("{0} ({1})" -f $Summary.OSVersion, $Summary.OSBuildNumber) -ValueColor 'Gray'
  Write-KeyValue -Key 'TimeZone'  -Value $Summary.TimeZone -ValueColor 'Gray'
}

function Write-JoinSummary {
  param([Parameter(Mandatory)]$Summary, [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[object]]$Findings)

  $statusColor = if ($Findings.Count -gt 0) { 'Yellow' } else { 'Green' }
  $statusText  = if ($Findings.Count -gt 0) { 'ATTENTION' } else { 'OK' }

  Write-UiLine '' 'Gray'
  Write-UiLine '========================================' 'DarkGray'
  Write-UiLine (' Identity Audit - {0}' -f $statusText) $statusColor
  Write-UiLine '========================================' 'DarkGray'
  Write-JoinIdentityLines -Summary $Summary
  Write-KeyValue -Key 'Findings' -Value $Findings.Count -ValueColor $statusColor
  if ($Summary.ExpectedDomain) { Write-KeyValue -Key 'Expected' -Value $Summary.ExpectedDomain -ValueColor 'Gray' }
  if ($Summary.ExportPath) { Write-KeyValue -Key 'CSV' -Value $Summary.ExportPath -ValueColor 'Gray' }
  Write-JoinFindingLines -Findings $Findings
  Write-UiLine '' 'Gray'
}

function Write-JoinFindingLines {
  param([Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[object]]$Findings)

  if ($Findings.Count -eq 0) { return }
  Write-UiLine '' 'Gray'
  Write-UiLine 'Findings:' 'Yellow'
  foreach ($f in ($Findings | Sort-Object @{Expression={ Get-SeverityRank -Severity $_.Severity }; Descending = $true }, Code)) {
    $c = switch ($f.Severity) { 'High' { 'Red' } 'Medium' { 'Yellow' } default { 'Gray' } }
    Write-UiLine ("- [{0}] {1}: {2}" -f $f.Severity, $f.Code, $f.Message) $c
  }
}

function Export-JoinSummary {
  param([Parameter(Mandatory)]$Summary, [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[object]]$Findings)

  try {
    Save-Csv -InputObject $Summary -Path $Summary.ExportPath
  } catch {
    Add-Finding -FindingList $Findings -Code 'EXPORT-Csv-Failed' -Severity 'Medium' -Message ("Export-Csv failed: {0}" -f $_.Exception.Message) -TimestampLocal
  }
}

function Invoke-JoinIdentityAudit {
  param(
    [Parameter(Mandatory)][System.Collections.IDictionary]$Bound,
    [Parameter(Mandatory)][string]$Mode,
    [switch]$Strict,
    [switch]$ShowSummary
  )

  $findings = Get-FindingsList
  if ($Mode -eq 'Remediate') {
    Add-Finding -FindingList $findings -Code 'JOIN-ModeDowngradeToAudit' -Severity 'Medium' -Message 'Remediate mode is not supported by this script; nothing was changed.'
  }
  $effective = Get-JoinEffectiveSettings -Bound $Bound -Findings $findings
  $computerInfo = Get-JoinComputerInfo -Findings $findings
  $computerSystem = Get-JoinComputerSystem -Findings $findings
  if ($effective.ExpectedDomain) { Add-JoinDomainFindings -ComputerSystem $computerSystem -ExpectedDomain $effective.ExpectedDomain -Findings $findings }

  $summary = Get-JoinSummary -ComputerInfo $computerInfo -ComputerSystem $computerSystem -Settings $effective
  $summary.FindingsCount = $findings.Count
  if ($summary.ExportPath) { Export-JoinSummary -Summary $summary -Findings $findings }
  $summary.FindingsCount = $findings.Count
  if ($ShowSummary) { Write-JoinSummary -Summary $summary -Findings $findings }

  # V2 output contract
  $resultToken = Get-OpenFindingResultToken -Findings $findings -Strict:$Strict -Failed:(-not $effective.ConfigUsable -or -not ($computerInfo -or $computerSystem))
  return Get-V2ResultObject -ScriptName '28-Join-Identity-Audit.ps1' -Mode $Mode -Result $resultToken -Findings (ConvertTo-ObjectArray -InputObject $findings) -Summary $summary -Metadata @{}
}

$v2Result = Invoke-JoinIdentityAudit -Bound $PSBoundParameters -Mode $Mode -Strict:$Strict -ShowSummary:(-not ($NoConsoleSummary -or $Quiet))
Write-ResultObject -ResultObject $v2Result -OutputFormat $OutputFormat -OutputPath $OutputPath
if ($PassThru) { $v2Result }
$resultToken = $v2Result.Result
exit (Get-V2ExitCode -Result $resultToken)
