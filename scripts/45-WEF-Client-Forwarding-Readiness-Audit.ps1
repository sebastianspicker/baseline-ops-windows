#requires -version 5.1
<#
.SYNOPSIS
WEF client readiness audit (Windows PowerShell 5.1).

.DESCRIPTION
Best-practice output model:
- Pipeline: structured objects only (safe for Export-Csv / ConvertTo-Json / Where-Object).
- Console: formatted output via Write-UiLine / Write-Information only.

Checks:
- WinRM service status and start mode.
- SubscriptionManager policy values from registry.
- Optional: the Windows Event Collector service (mainly collector-side; stored as indicator).

Optional JSON config (ExportDelimiter, ExportEncoding, ExportIncludeTimestampInRows, ConsoleSummary).
A file that cannot be used (missing, empty, invalid, wrong value) makes the run FAIL.

.PARAMETER ExportPath
Optional base CSV path. Creates:
- <ExportPath>                 (summary)
- <ExportPath>-findings.csv
- <ExportPath>-indicators.csv

.PARAMETER IncludeWecutilCheck
If set, checks the Windows Event Collector service and stores the output in indicators. Audit only reads
('wecutil es' while the service runs). With -Mode Remediate it runs 'wecutil qc /q', which changes the service
configuration and honors -WhatIf and -Confirm.

.PARAMETER ConfigPath
Optional JSON config path supplied with $ConfigPath.

.PARAMETER PassThru
If set, emits the v2 result object to the pipeline.

.PARAMETER Mode
'Audit' reads only. 'Remediate' changes something only together with -IncludeWecutilCheck.

.OUTPUTS
None by default; with -PassThru one v2 result object.

.NOTES
PowerShell 5.1 compatible.
.EXAMPLE
  .\45-WEF-Client-Forwarding-Readiness-Audit.ps1

#>


[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
  [string]$ExportPath,
  [switch]$IncludeWecutilCheck,
  [string]$ConfigPath,
  [switch]$PassThru

,
  [ValidateSet('Audit','Remediate')][string]$Mode = 'Audit',
  [ValidateSet('Console','Json','Csv','None')][string]$OutputFormat = 'Console',
  [string]$OutputPath,
  [switch]$Strict,
  [switch]$Quiet,
  [switch]$NoColor
)

. (Join-Path $PSScriptRoot '_lib/Bootstrap.ps1')
function Initialize-Capability45Runtime {
  param($EntryBoundParameters)
  $RunState = @{

  }
Import-Module (Join-Path $script:LibPath 'Output.psm1') -Force
Import-Module (Join-Path $script:LibPath 'Common.psm1') -Force
Import-Module (Join-Path $script:LibPath 'JsonCatalog.psm1') -Force
Import-Module (Join-Path $script:LibPath 'External.psm1') -Force -DisableNameChecking
Import-Module (Join-Path $script:LibPath 'Results.psm1') -Force
Import-Module (Join-Path $script:LibPath Serialization.psm1) -Force


Set-StrictMode -Version Latest
$script:__V2Context = Initialize-V2Context -ScriptName '45-WEF-Client-Forwarding-Readiness-Audit.ps1' -BoundParameters $EntryBoundParameters `
  -Values @{ Mode = $Mode; ConfigPath = $ConfigPath; OutputFormat = $OutputFormat; OutputPath = $OutputPath; PassThru = $PassThru; Strict = $Strict; Quiet = $Quiet; NoColor = $NoColor; DeriveRemediate = $false }
if ($script:__V2Context.Quiet) { $InformationPreference = 'SilentlyContinue'; $VerbosePreference = 'SilentlyContinue' }
$script:NoColor = [bool]$script:__V2Context.NoColor
$ErrorActionPreference = 'Stop'

$RunState.isWindowsHost = ($env:OS -eq 'Windows_NT')
  $script:RunState = $RunState
}

. Initialize-Capability45Runtime -EntryBoundParameters $PSBoundParameters
if (-not $RunState.isWindowsHost) {
  $summary = [pscustomobject]@{
    ComputerName = $env:COMPUTERNAME
    Timestamp    = Get-Date
    Mode         = $Mode
    Supported    = $false
    Notes        = @('Skipped: this script is only supported on Windows hosts.')
  }
  $unsupportedResult = if ($Strict) { 'FAIL' } else { 'WARN' }
  $RunState.result = Get-V2ResultObject -ScriptName '45-WEF-Client-Forwarding-Readiness-Audit.ps1' -Mode $Mode -Result $unsupportedResult -Findings @() -Summary $summary -Metadata @{ UnsupportedHost = $true }
  Write-ResultObject -ResultObject $RunState.result -OutputFormat $OutputFormat -OutputPath $OutputPath
  if ($PassThru) { $RunState.result }
  exit (Get-V2ExitCode -Result $unsupportedResult)
}

# ----------------------------
# Defaults (used when no configuration file is given)
# ----------------------------
function Initialize-WefAuditState {
  param([hashtable]$RunState)
$RunState.Defaults = @{
  ExportEncoding                 = 'UTF8'  # Windows PowerShell 5.1 typically writes UTF-8 with BOM via Export-Csv.
  ExportDelimiter                = ','
  ExportIncludeTimestampInRows   = $true
  ConsoleSummary                 = $true
}
# Fixed: a config file must not choose which registry key is copied into the report.
$script:SubscriptionManagerKey = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\EventForwarding\SubscriptionManager'

# Script state
$script:Findings = Get-FindingsList
}
. Initialize-WefAuditState -RunState $RunState

function Assert-WefConfigValue {
  param([string]$Name, [object]$Value)

  $valid = switch ($Name) {
    'ExportDelimiter' { $Value -is [string] -and $Value.Length -eq 1 }
    'ExportEncoding' { $Value -is [string] -and $Value -in 'UTF8', 'Unicode', 'BigEndianUnicode', 'UTF32', 'ASCII', 'Default', 'OEM' }
    default { $Value -is [bool] }
  }
  if (-not $valid) { throw "WEF configuration cannot be used: $Name has an invalid value." }
}

function Read-WefConfig {
  param([string]$Path, [hashtable]$Defaults)

  $config = $Defaults.Clone()
  $data = Read-RequiredJsonFile -Path $Path -Label 'WEF configuration'
  if ($null -eq $data) { return $config }
  foreach ($key in @($Defaults.Keys)) {
    $property = $data.PSObject.Properties[$key]
    if ($null -eq $property) { continue }
    Assert-WefConfigValue -Name $key -Value $property.Value
    $config[$key] = $property.Value
  }
  $otherKey = [string](Get-OptionalProperty -Object $data -Name 'RegistrySubscriptionManagerKey')
  if ($otherKey -and $otherKey -ne $script:SubscriptionManagerKey) {
    $null = Add-Finding -FindingList $script:Findings -Code 'WEF-ConfigKeyIgnored' -Severity 'Medium' `
      -Message 'RegistrySubscriptionManagerKey in the config file is ignored; only the SubscriptionManager policy key is read.'
  }
  return $config
}

function Get-SuffixedPath {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$BasePath,
    [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$Suffix
  )

  if ($BasePath -match '\.csv$') { return ($BasePath -replace '\.csv$', "$Suffix") }
  return "$BasePath$Suffix"
}


function Get-WinRmState {
  [CmdletBinding()]
  param()

  $svc = $null

  try {
    $svc = Get-Service -Name 'WinRM' -ErrorAction Stop
  }
  catch {
    $null = Add-Finding -FindingList $script:Findings -Code 'WEF-WinRMServiceMissingOrNoAccess' -Severity 'High' -Message ("WinRM service could not be queried: {0}" -f $_.Exception.Message)
    return [pscustomobject]@{ Status = $null; StartMode = $null }
  }

  if ($svc.Status -ne 'Running') {
    $null = Add-Finding -FindingList $script:Findings -Code 'WEF-WinRMNotRunning' -Severity 'High' -Message ("WinRM service is {0}; WEF sources require WinRM/WSMan." -f $svc.Status)
  }

  return [pscustomobject]@{ Status = [string]$svc.Status; StartMode = (Get-WinRmStartMode) }
}

function Get-WinRmStartMode {
  try {
    # S11 note: 'WinRM' is a hardcoded literal, safe from WQL injection.
    # If refactored to a variable, apply: $escaped = $name -replace "'", "''"
    $startMode = (Get-CimInstance -ClassName Win32_Service -Filter "Name='WinRM'" -ErrorAction Stop).StartMode
    if ($startMode -eq 'Disabled') {
      $null = Add-Finding -FindingList $script:Findings -Code 'WEF-WinRMDisabled' -Severity 'High' -Message 'WinRM start mode is Disabled; client is not WEF-ready.'
    }
    return $startMode
  }
  catch {
    $null = Add-Finding -FindingList $script:Findings -Code 'WEF-WinRMStartModeUnknown' -Severity 'Low' -Message ("WinRM start mode could not be determined: {0}" -f $_.Exception.Message)
    return $null
  }
}

function Get-RegistryValueText {
  # All non-empty values of one key.
  param([string]$Path)

  if (-not (Test-Path -Path $Path)) { return }
  $keyItem = Get-Item -Path $Path -ErrorAction Stop
  foreach ($valueName in $keyItem.GetValueNames()) {
    $text = [string]$keyItem.GetValue($valueName)
    if ($text) { $text }
  }
}

function Get-SubscriptionManagerPolicy {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$RegistryKeyPath
  )

  $values = @()
  $readFailed = $false

  try {
    $values = @(Get-RegistryValueText -Path $RegistryKeyPath)
  }
  catch {
    $readFailed = $true
    $null = Add-Finding -FindingList $script:Findings -Code 'WEF-SubscriptionManagerReadFailed' -Severity 'Medium' -Message ("SubscriptionManager key could not be read: {0}" -f $_.Exception.Message)
  }

  $joined = if ($values.Count -gt 0) { ($values -join ' | ') } else { $null }
  if (-not $joined -and -not $readFailed) {
    $null = Add-Finding -FindingList $script:Findings -Code 'WEF-SubscriptionManagerMissing' -Severity 'Medium' -Message 'No SubscriptionManager policy value found; client likely not bound to a collector via GPO.'
  }

  return [pscustomobject]@{
    ValueJoined = $joined
    ValueCount  = $values.Count
    Values      = [string[]]$values
  }
}

function Invoke-Wecutil {
  param([string[]]$Arguments)

  # wecutil command reference.
  $native = Invoke-NativeCommand -Command 'wecutil.exe' -Arguments $Arguments -CaptureOutput -Quiet `
    -TimeoutSeconds 60 -MaxOutputBytes 262144 -WarningAction SilentlyContinue
  if ($null -eq $native) { throw 'wecutil.exe could not be resolved.' }
  if ($native.TimedOut) { throw 'wecutil.exe timed out.' }
  if ($native.ExitCode -ne 0) { throw ('wecutil.exe exited with code {0}.' -f $native.ExitCode) }
  return (@([string]$native.Stdout, [string]$native.Stderr) -join [Environment]::NewLine).Trim()
}

function Invoke-WecutilQc {
  [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
  param()

  try {
    # The question itself fails in a session without a console.
    if (-not $PSCmdlet.ShouldProcess('Windows Event Collector service', 'wecutil qc /q')) { return $null }
    return Invoke-Wecutil -Arguments @('qc', '/q')
  }
  catch {
    $null = Add-Finding -FindingList $script:Findings -Code 'WEF-WecutilQcFailed' -Severity 'High' -Message ("wecutil qc /q failed: {0}" -f $_.Exception.Message)
    return $null
  }
}

function Get-WecsvcState {
  try {
    $svc = Get-Service -Name 'Wecsvc' -ErrorAction Stop
    return [pscustomobject]@{ Status = [string]$svc.Status; StartType = [string]$svc.StartType }
  }
  catch {
    if ($_.FullyQualifiedErrorId -like 'NoServiceFoundForGivenName*') {
      $null = Add-Finding -FindingList $script:Findings -Code 'WEF-WecsvcNotInstalled' -Severity 'Info' -Message 'The Windows Event Collector service does not exist on this system.'
    } else {
      $null = Add-Finding -FindingList $script:Findings -Code 'WEF-WecsvcQueryFailed' -Severity 'Medium' -Message ("Windows Event Collector service could not be checked: {0}" -f $_.Exception.Message)
    }
    return $null
  }
}

function Get-WefCollectorState {
  # Read-only: wecutil es runs only against a service that already runs, so nothing gets started.
  $state = Get-WecsvcState
  if ($null -eq $state) { return $null }
  if ($state.Status -ne 'Running') {
    $null = Add-Finding -FindingList $script:Findings -Code 'WEF-WecsvcNotRunning' -Severity 'Info' -Message ("Windows Event Collector service is {0}; subscriptions were not listed (normal on a forwarding client)." -f $state.Status)
    return $null
  }
  try {
    return Invoke-Wecutil -Arguments @('es')
  }
  catch {
    $null = Add-Finding -FindingList $script:Findings -Code 'WEF-WecutilCheckFailed' -Severity 'Medium' -Message ("Collector subscriptions could not be checked: {0}" -f $_.Exception.Message)
    return $null
  }
}

function Invoke-WefQuickConfig {
  $before = Get-WecsvcState
  $output = Invoke-WecutilQc
  if (@($script:Findings | Where-Object { $_.Code -eq 'WEF-WecutilQcFailed' }).Count -gt 0) { return $null }
  if ($null -eq $output) {
    $null = Add-Finding -FindingList $script:Findings -Code 'WEF-WecutilQcSkipped' -Severity 'Low' -Message 'wecutil qc /q was not run (-WhatIf or not confirmed).'
    return $null
  }
  Add-WefQuickConfigReadback -Before $before
  return $output
}

function Add-WefQuickConfigReadback {
  param($Before)

  $after = Get-WecsvcState
  $previous = if ($Before) { "{0}, {1}" -f $Before.Status, $Before.StartType } else { 'unknown' }
  if ($after -and $after.Status -eq 'Running' -and $after.StartType -eq 'Automatic') {
    $null = Add-Finding -FindingList $script:Findings -Code 'WEF-WecutilQcApplied' -Severity 'Info' -Message ("Windows Event Collector service is running with automatic start (before: {0})." -f $previous)
  } else {
    $null = Add-Finding -FindingList $script:Findings -Code 'WEF-WecutilQcNotVerified' -Severity 'High' -Message ("wecutil qc /q ran, but the service is not running with automatic start (before: {0})." -f $previous)
  }
}

function Get-WefCollectorCheck {
  param([bool]$ConfigFailed)

  if (-not $IncludeWecutilCheck) {
    if ($Mode -eq 'Remediate') {
      $null = Add-Finding -FindingList $script:Findings -Code 'WEF-ModeDowngradeToAudit' -Severity 'Medium' -Message 'Remediate changes something only with -IncludeWecutilCheck; nothing was changed.'
    }
    return $null
  }
  if ($Mode -eq 'Remediate' -and -not $ConfigFailed) { return Invoke-WefQuickConfig }
  $null = Add-Finding -FindingList $script:Findings -Code 'WEF-WecutilQcNotRun' -Severity 'Info' -Message 'wecutil qc changes the collector service and runs only with -Mode Remediate; the service was only read.'
  return Get-WefCollectorState
}

function Get-FindingCounts {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Findings
  )

  $counts = @{ High=0; Medium=0; Low=0 }
  foreach ($f in $Findings) {
    if ($null -ne $f -and $counts.ContainsKey([string]$f.Severity)) {
      $counts[[string]$f.Severity]++
    }
  }
  return $counts
}

function Write-WefSummaryState {
  param($Result)

  $winrmOk = ($Result.Indicators.WinRM_ServiceStatus -eq 'Running' -and $Result.Indicators.WinRM_StartMode -ne 'Disabled')
  $winrmText = if ($winrmOk) { 'OK' } else { 'NOT OK' }
  $winrmStyle = if ($winrmOk) { 'Success' } else { 'Error' }
  Write-ConsoleLine ("WinRM        : {0} (Status={1}, StartMode={2})" -f $winrmText, $Result.Indicators.WinRM_ServiceStatus, $Result.Indicators.WinRM_StartMode) -Style $winrmStyle

  if ($Result.Indicators.SubscriptionManagerPolicy) {
    Write-ConsoleLine ("SubMgrPolicy : Present ({0} value(s))" -f $Result.Indicators.SubscriptionManagerValueCount) -Style 'Success'
  }
  else {
    Write-ConsoleLine 'SubMgrPolicy : Missing or not readable' -Style 'Warning'
  }

  Write-WefSummaryConfig -Result $Result
}

function Write-WefSummaryConfig {
  param($Result)

  $source = if ($Result.Indicators.UsedDefaultConfig) { 'Defaults in use' } else { 'Loaded' }
  Write-ConsoleLine ("Config       : {0} (ConfigPath='{1}')" -f $source, $Result.Indicators.ConfigPath) -Style 'Muted'
  if ($Result.Indicators.ConfigLoadError) {
    Write-ConsoleLine ("ConfigError  : {0}" -f $Result.Indicators.ConfigLoadError) -Style 'Warning'
  }
  if ($Result.Indicators.WecutilQcOutput) {
    Write-ConsoleLine 'Wecutil      : Collected (see Indicators.WecutilQcOutput)' -Style 'Muted'
  }
}

function Write-WefSummaryFindings {
  param([object[]]$Findings)

  if ($Findings.Count -eq 0) { return }
  Write-ConsoleLine ''
  Write-ConsoleLine 'Top findings:' -Style 'Header'
  $rank = @{ High = 0; Medium = 1; Low = 2; Info = 3 }
  $styles = @{ High = 'Error'; Medium = 'Warning'; Low = 'Info'; Info = 'Default' }
  $Findings |
    Sort-Object @{Expression={ $rank[[string]$_.Severity] }}, Code |
    Select-Object -First 10 |
    ForEach-Object {
      $style = $styles[[string]$_.Severity]
      Write-ConsoleLine ("- [{0}] {1}: {2}" -f $_.Severity, $_.Code, $_.Message) -Style $style
    }
}

function Write-PrettySummary {
  [CmdletBinding()]
  param([Parameter(Mandatory)][ValidateNotNull()][psobject]$Result)

  $counts = Get-FindingCounts -Findings $Result.Findings
  $open = $counts.High + $counts.Medium + $counts.Low
  $headlineStyle = if ($open -gt 0) { 'Warning' } else { 'Success' }

  Write-ConsoleLine ''
  Write-ConsoleLine '============================================================' -Style 'Muted'
  Write-ConsoleLine 'WEF Client Forwarding Readiness Audit' -Style 'Header'
  Write-ConsoleLine '============================================================' -Style 'Muted'
  Write-ConsoleLine ("ComputerName : {0}" -f $Result.Summary.ComputerName) -Style 'Info'
  Write-ConsoleLine ("Timestamp    : {0}" -f $Result.Summary.Timestamp) -Style 'Info'
  Write-ConsoleLine ("Result       : Findings={0} (High={1}, Medium={2}, Low={3})" -f $Result.Summary.FindingsCount, $counts.High, $counts.Medium, $counts.Low) -Style $headlineStyle
  Write-ConsoleLine ''

  Write-WefSummaryState -Result $Result
  Write-WefSummaryFindings -Findings @($Result.Findings)
  Write-ConsoleLine ''
  Write-ConsoleLine 'Tip: Use -PassThru for the result object, or -OutputFormat Json with -OutputPath for a file.' -Style 'Muted'
  Write-ConsoleLine ''
}

function Save-WefCsv {
  param([AllowEmptyCollection()][object[]]$InputObject, [string]$Path, [hashtable]$Config)

  Save-Csv -InputObject $InputObject -Path $Path
  # Save-Csv writes comma-separated UTF-8; rewrite the sanitized rows only for another configured format.
  if ($InputObject.Count -gt 0 -and ($Config.ExportDelimiter -ne ',' -or $Config.ExportEncoding -ne 'UTF8')) {
    # Read completely before writing the same file.
    @(Import-Csv -LiteralPath $Path) |
      Export-Csv -LiteralPath $Path -NoTypeInformation -Delimiter $Config.ExportDelimiter -Encoding $Config.ExportEncoding -WhatIf:$false -Confirm:$false
  }
}

function Export-WefReport {
  param($Result, [hashtable]$Config)

  try {
    $rowTimestamp = if ($Config.ExportIncludeTimestampInRows) { Get-Date } else { $null }
    $rows = @($Result.Findings | ForEach-Object {
      [pscustomobject]@{
        ComputerName = $env:COMPUTERNAME
        Timestamp    = $rowTimestamp
        Code         = $_.Code
        Severity     = $_.Severity
        Message      = $_.Message
      }
    })
    Save-WefCsv -InputObject @($Result.Summary) -Path $ExportPath -Config $Config
    Save-WefCsv -InputObject $rows -Path (Get-SuffixedPath -BasePath $ExportPath -Suffix '-findings.csv') -Config $Config
    Save-WefCsv -InputObject @($Result.Indicators) -Path (Get-SuffixedPath -BasePath $ExportPath -Suffix '-indicators.csv') -Config $Config
  }
  catch {
    $null = Add-Finding -FindingList $script:Findings -Code 'WEF-ExportFailed' -Severity 'Medium' -Message ("CSV export failed: {0}" -f $_.Exception.Message)
    $Result.Findings = $script:Findings.ToArray()
    $Result.Summary.FindingsCount = $script:Findings.Count
  }
}

# ----------------------------
# Main
# ----------------------------
function Invoke-Capability45MainPhase01 {
  param([hashtable]$RunState)
  $RunState.configError = $null
  $RunState.config = $RunState.Defaults
  try {
    $RunState.config = Read-WefConfig -Path $ConfigPath -Defaults $RunState.Defaults
  } catch {
    $RunState.configError = $_.Exception.Message
    $null = Add-Finding -FindingList $script:Findings -Code 'WEF-ConfigInvalid' -Severity 'High' -Message $RunState.configError
  }

  $winrmState = Get-WinRmState
  $subMgrInfo = Get-SubscriptionManagerPolicy -RegistryKeyPath $script:SubscriptionManagerKey
  $wecutilOutput = Get-WefCollectorCheck -ConfigFailed ([bool]$RunState.configError)

  $indicators = [pscustomobject]@{
    ComputerName                  = $env:COMPUTERNAME
    Timestamp                     = Get-Date
    WinRM_ServiceStatus           = $winrmState.Status
    WinRM_StartMode               = $winrmState.StartMode
    SubscriptionManagerPolicy     = $subMgrInfo.ValueJoined
    SubscriptionManagerValueCount = $subMgrInfo.ValueCount
    SubscriptionManagerValues     = $subMgrInfo.Values
    WecutilQcOutput               = $wecutilOutput
    ConfigPath                    = $ConfigPath
    UsedDefaultConfig             = [bool]($RunState.configError -or -not $ConfigPath)
    ConfigLoadError               = $RunState.configError
  }

  $summary = [pscustomobject]@{
    ComputerName  = $env:COMPUTERNAME
    FindingsCount = $script:Findings.Count
    Timestamp     = Get-Date
  }

  $RunState.result = [pscustomobject]@{
    Summary    = $summary
    Findings   = $script:Findings.ToArray()
    Indicators = $indicators
  }
}
function Invoke-Capability45MainPhase02 {
  param([hashtable]$RunState)
  if ($ExportPath) { Export-WefReport -Result $RunState.result -Config $RunState.config }

  # Console summary (host/information stream only)
  if ($RunState.config.ConsoleSummary -and -not $Quiet) {
    Write-PrettySummary -Result $RunState.result
  }
}
function Invoke-Capability45Main {
  param([hashtable]$RunState)
  . Invoke-Capability45MainPhase01 -RunState $RunState
  . Invoke-Capability45MainPhase02 -RunState $RunState
}
. Invoke-Capability45Main -RunState $RunState

# V2 output contract
$findings = ConvertTo-ObjectArray -InputObject $script:Findings.ToArray()
$failedCodes = 'WEF-ConfigInvalid', 'WEF-WecutilQcFailed', 'WEF-WecutilQcNotVerified'
$resultToken = Get-OpenFindingResultToken -Findings $findings -Strict:$Strict `
  -Failed:([bool]($findings | Where-Object { $_.Code -in $failedCodes }))
$v2Result = Get-V2ResultObject -ScriptName '45-WEF-Client-Forwarding-Readiness-Audit.ps1' -Mode $Mode -Result $resultToken -Findings $findings -Summary $RunState.result.Summary -Metadata @{ Indicators = $RunState.result.Indicators }
Write-ResultObject -ResultObject $v2Result -OutputFormat $OutputFormat -OutputPath $OutputPath
if ($PassThru) { $v2Result }
exit (Get-V2ExitCode -Result $resultToken)
