#requires -version 5.1
<#
.SYNOPSIS
Audits Windows network configuration per interface (IP, gateways, DNS) and prints a readable console report.

.DESCRIPTION
Uses Get-NetIPConfiguration (NetTCPIP) for structured per-interface data.
Optionally exports CSV files (summary + interfaces).
Optionally loads a JSON config from $JsonPath. A file that is given but cannot be used (missing, empty,
invalid, wrong type) gives the result FAIL.
No connected interface and a failed query are findings.
This script only audits. -Mode Remediate changes nothing and adds the finding NET-ModeDowngradeToAudit.

.DESIGN GOALS
- Pipeline: structured objects only (safe for Export-Csv / ConvertTo-Json / Where-Object).
- Console: all formatting uses Write-UiLine or Write-Information and does not write strings or format objects to the pipeline.

.PARAMETER ExportPath
Optional base file path for CSV exports. Creates:
<base>_summary.csv and <base>_interfaces.csv in the target folder (UTF-8, comma-separated).

.PARAMETER IncludeHidden
If set, includes ALL interfaces (virtual/loopback/disconnected) via Get-NetIPConfiguration -All.

.PARAMETER JsonPath
Optional path to a JSON config file supplied with $JsonPath. -ConfigPath means the same file; naming two
different files gives FAIL.

.PARAMETER Quiet
Suppress console output.

.PARAMETER PassThru
Emit structured pipeline output (object with Summary and Interfaces).
If not set, no pipeline output is emitted (interactive-friendly).


.PARAMETER Mode
  'Audit' or 'Remediate'. This script only audits.

.PARAMETER ConfigPath
  Same as -JsonPath.

.PARAMETER OutputFormat
  Output format: Console, Json, Csv, or None.

.PARAMETER OutputPath
  File path for Json/Csv output.

.PARAMETER Strict
  Treat warnings as failures.

.PARAMETER NoColor
  Disable colored output.

.OUTPUTS
With -PassThru: PSCustomObject with Summary and Interfaces.
Without -PassThru: no pipeline output.
.EXAMPLE
  .\29-Network-Config-Audit.ps1

#>


[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
  [ValidateNotNullOrEmpty()]
  [string]$ExportPath,

  [switch]$IncludeHidden,

  [ValidateNotNullOrEmpty()]
  [string]$JsonPath = $null,

  [switch]$Quiet,

  [switch]$PassThru

,
  [ValidateSet('Audit','Remediate')][string]$Mode = 'Audit',
  [string]$ConfigPath,
  [ValidateSet('Console','Json','Csv','None')][string]$OutputFormat = 'Console',
  [string]$OutputPath,
  [switch]$Strict,
  [switch]$NoColor
)

. (Join-Path $PSScriptRoot '_lib/Bootstrap.ps1')
function Initialize-Capability29Runtime {
  param($EntryBoundParameters)
  $RunState = @{

  }
Import-Module (Join-Path $script:LibPath 'Output.psm1') -Force
Import-Module (Join-Path $script:LibPath 'Console.psm1') -Force
Import-Module (Join-Path $script:LibPath 'Common.psm1') -Force -DisableNameChecking
Import-Module (Join-Path $script:LibPath 'External.psm1') -Force -DisableNameChecking
Import-Module (Join-Path $script:LibPath 'Results.psm1') -Force
Import-Module (Join-Path $script:LibPath 'Validation.psm1') -Force
Import-Module (Join-Path $script:LibPath 'JsonCatalog.psm1') -Force
Import-Module (Join-Path $script:LibPath Serialization.psm1) -Force


Set-StrictMode -Version Latest
$script:__V2Context = Initialize-V2Context -ScriptName '29-Network-Config-Audit.ps1' -BoundParameters $EntryBoundParameters `
  -Values @{ Mode = $Mode; ConfigPath = $ConfigPath; OutputFormat = $OutputFormat; OutputPath = $OutputPath; PassThru = $PassThru; Strict = $Strict; Quiet = $Quiet; NoColor = $NoColor; DeriveRemediate = $false }
if ($script:__V2Context.Quiet) { $InformationPreference = 'SilentlyContinue'; $VerbosePreference = 'SilentlyContinue' }
$script:NoColor = [bool]$script:__V2Context.NoColor
$ErrorActionPreference = 'Stop'

$RunState.isWindowsHost = ($env:OS -eq 'Windows_NT')
  $script:RunState = $RunState
}

. Initialize-Capability29Runtime -EntryBoundParameters $PSBoundParameters
if (-not $RunState.isWindowsHost) {
  $summary = [pscustomobject]@{
    ComputerName = $env:COMPUTERNAME
    Timestamp    = Get-Date
    Mode         = $Mode
    Supported    = $false
    Notes        = @('Skipped: this script is only supported on Windows hosts.')
  }
  $unsupportedResult = if ($Strict) { 'FAIL' } else { 'WARN' }
  $RunState.result = Get-V2ResultObject -ScriptName '29-Network-Config-Audit.ps1' -Mode $Mode -Result $unsupportedResult -Findings @() -Summary $summary -Metadata @{ UnsupportedHost = $true }
  Write-ResultObject -ResultObject $RunState.result -OutputFormat $OutputFormat -OutputPath $OutputPath
  if ($PassThru) { $RunState.result }
  exit (Get-V2ExitCode -Result $unsupportedResult)
}

function Resolve-ExportFolderAndBase {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)]
    [ValidateNotNullOrEmpty()]
    [string]$ExportPath
  )

  $folder = Split-Path -Path $ExportPath -Parent
  if (-not $folder) { $folder = (Get-Location).Path }

  $base = [IO.Path]::GetFileNameWithoutExtension($ExportPath)
  if (-not $base) { throw "ExportPath must include a filename (e.g. C:\Temp\net_audit.csv)." }

  [pscustomobject]@{
    Folder = $folder
    Base   = $base
  }
}

function Get-DefaultConfig {
  [CmdletBinding()]
  param()

  [pscustomobject]@{
    FilterWhenNotIncludeHidden = $true
    ConsoleSummary            = $true
    ConsoleShowInterfaces     = $true
    ConsoleShowIssuesTable    = $true
    ConsoleUseInformation     = $false # If $true: Write-Information; else: Write-UiLine.
    ConsoleWidthHint          = 240     # Used only for Out-String -Width to reduce wrapping.
  }
}

function Set-NetworkConfigValue {
  param([Parameter(Mandatory)]$Config, [Parameter(Mandatory)]$Json)

  foreach ($name in @('FilterWhenNotIncludeHidden', 'ConsoleSummary', 'ConsoleShowInterfaces', 'ConsoleShowIssuesTable', 'ConsoleUseInformation')) {
    $value = Get-OptionalProperty -Object $Json -Name $name
    if ($null -eq $value) { continue }
    if ($value -isnot [bool]) { throw "$name in the configuration file must be true or false." }
    $Config.$name = $value
  }
  Set-NetworkConfigWidth -Config $Config -Json $Json
}

function Set-NetworkConfigWidth {
  param([Parameter(Mandatory)]$Config, [Parameter(Mandatory)]$Json)

  $width = Get-OptionalProperty -Object $Json -Name 'ConsoleWidthHint'
  if ($null -eq $width) { return }
  if (-not ($width -is [int] -or $width -is [long]) -or $width -lt 1 -or $width -gt 10000) { throw 'ConsoleWidthHint in the configuration file must be a whole number from 1 to 10000.' }
  $Config.ConsoleWidthHint = [int]$width
}

# Throws when a file is named that cannot be used.
function Import-NetworkConfig {
  param([AllowNull()][AllowEmptyString()][string]$Path, [AllowNull()][AllowEmptyString()][string]$CommonPath)

  if ($Path -and $CommonPath -and $Path -ne $CommonPath) { throw '-JsonPath and -ConfigPath name different files.' }
  if (-not $Path) { $Path = $CommonPath }
  $config = Get-DefaultConfig
  $json = Read-RequiredJsonFile -Path $Path
  if ($null -ne $json) { Set-NetworkConfigValue -Config $config -Json $json }
  return $config
}

function To-ConsoleTableText {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)]
    [object[]]$InputObjects,

    [Parameter(Mandatory)]
    [int]$Width
  )

  # Console-only formatting; caller must write via Write-UiLine/Write-Information.
  return ($InputObjects | Format-Table -AutoSize | Out-String -Width $Width)
}

function Write-ConsoleInterfaces {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)]
    [AllowEmptyCollection()]
    [object[]]$Interfaces,

    [Parameter(Mandatory)]
    [pscustomobject]$Config
  )

  Write-ConsoleLine -Text "Interfaces (IP + DNS):" -Color White -Config $Config

  $rows = @(
    $Interfaces |
      Sort-Object InterfaceIndex, InterfaceAlias |
      Select-Object InterfaceAlias, IPv4Address, IPv6Address, DnsServers
  )

  if ($rows.Count -eq 0) {
    Write-ConsoleLine -Text "  (none)" -Color DarkGray -Config $Config
    return
  }

  $text = To-ConsoleTableText -InputObjects $rows -Width $Config.ConsoleWidthHint
  if ($Config.ConsoleUseInformation) { Write-Information -InformationAction Continue -MessageData $text }
  else { Write-UiLine $text }
}

function Get-NetworkConfiguration {
  param([switch]$IncludeHidden, [Parameter(Mandatory)]$Config)

  $null = Ensure-Cmdlet -Name 'Get-NetIPConfiguration'
  # Get-NetIPConfiguration without parameters returns non-virtual connected interfaces;
  # -All returns all interfaces (including virtual/loopback/disconnected).
  if ($IncludeHidden) { return Get-NetIPConfiguration -All -ErrorAction Stop }
  $all = Get-NetIPConfiguration -ErrorAction Stop
  if (-not $Config.FilterWhenNotIncludeHidden) { return $all }
  return $all | Where-Object { $_.IPv4Address -or $_.IPv6Address -or $_.IPv4DefaultGateway -or $_.IPv6DefaultGateway -or $_.DNSServer }
}

function ConvertTo-NetworkInterfaceRow {
  param([Parameter(Mandatory)]$Interface)

  $dnsServer = $Interface.DNSServer
  $netProfile = $Interface.NetProfile
  [pscustomobject]@{
    InterfaceAlias        = $Interface.InterfaceAlias
    InterfaceIndex        = $Interface.InterfaceIndex
    InterfaceDescription  = $Interface.InterfaceDescription
    NetProfileName        = if ($netProfile) { $netProfile.Name } else { $null }
    IPv4Address           = Join-NetworkValue -InputObject $Interface.IPv4Address -Name 'IPAddress'
    IPv6Address           = Join-NetworkValue -InputObject $Interface.IPv6Address -Name 'IPAddress'
    IPv4Gateway           = Join-NetworkValue -InputObject $Interface.IPv4DefaultGateway -Name 'NextHop'
    IPv6Gateway           = Join-NetworkValue -InputObject $Interface.IPv6DefaultGateway -Name 'NextHop'
    DnsServers            = Join-NetworkValue -InputObject $dnsServer -Name 'ServerAddresses'
    # DnsSuffix is not guaranteed on all objects -> safe lookup.
    DnsSuffix             = Get-OptionalProperty -Object $Interface -Name 'DnsSuffix'
  }
}

# $null instead of an empty text when there is nothing to join.
function Join-NetworkValue {
  param([AllowNull()]$InputObject, [Parameter(Mandatory)][string]$Name)

  $values = @(foreach ($item in $InputObject) { Get-OptionalProperty -Object $item -Name $Name })
  if ($values.Count -eq 0) { return $null }
  return $values -join ', '
}

function Get-NetworkInterfaceRow {
  param([switch]$IncludeHidden, [Parameter(Mandatory)]$Config, [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[object]]$Findings)

  try {
    return @(foreach ($item in (Get-NetworkConfiguration -IncludeHidden:$IncludeHidden -Config $Config)) { ConvertTo-NetworkInterfaceRow -Interface $item })
  } catch {
    Add-Finding -FindingList $Findings -Code 'NET-QueryFailed' -Severity 'High' -Message ("Network configuration could not be checked: {0}" -f $_.Exception.Message)
  }
}

function Test-NetworkInterfaceIssue {
  param([Parameter(Mandatory)]$Interface)
  return [bool]((-not $Interface.DnsServers) -or ((-not $Interface.IPv4Gateway) -and (-not $Interface.IPv6Gateway)))
}

function Add-NetworkInterfaceFinding {
  param([Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Interfaces, [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[object]]$Findings)

  foreach ($iface in $Interfaces) {
    if (-not (Test-NetworkInterfaceIssue -Interface $iface)) { continue }
    $issueType = @()
    if (-not $iface.DnsServers) { $issueType += 'missing DNS' }
    if (-not $iface.IPv4Gateway -and -not $iface.IPv6Gateway) { $issueType += 'missing gateway' }
    Add-Finding -FindingList $Findings -Code 'NET-InterfaceIssue' -Severity 'Medium' `
      -Message ("Interface '{0}' has {1}" -f $iface.InterfaceAlias, ($issueType -join ' and ')) `
      -Extra @{ InterfaceAlias = $iface.InterfaceAlias; InterfaceIndex = $iface.InterfaceIndex; IPv4Address = $iface.IPv4Address; DnsServers = $iface.DnsServers }
  }
}

function Export-NetworkReport {
  param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)]$Summary, [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Interfaces)

  $target = Resolve-ExportFolderAndBase -ExportPath $Path
  Save-Csv -InputObject $Summary -Path (Join-Path $target.Folder ($target.Base + '_summary.csv'))
  Save-Csv -InputObject $Interfaces -Path (Join-Path $target.Folder ($target.Base + '_interfaces.csv'))
}

function Write-NetworkIssueTable {
  param([Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Interfaces, [Parameter(Mandatory)]$Config)

  if ($Interfaces.Count -eq 0) { return }
  $issues = @($Interfaces | Where-Object { Test-NetworkInterfaceIssue -Interface $_ })
  if ($issues.Count -eq 0) {
    Write-ConsoleLine -Text "No obvious issues detected (missing DNS and/or gateway)." -Color Green -Config $Config
    return
  }
  Write-ConsoleLine -Text ("Potential issues: {0} interface(s) missing DNS and/or gateway" -f $issues.Count) -Color Yellow -Config $Config
  $issueRows = @($issues | Select-Object InterfaceAlias, InterfaceIndex, IPv4Address, IPv6Address, IPv4Gateway, IPv6Gateway, DnsServers)
  $issuesText = To-ConsoleTableText -InputObjects $issueRows -Width $Config.ConsoleWidthHint
  if ($Config.ConsoleUseInformation) { Write-Information -InformationAction Continue -MessageData $issuesText }
  else { Write-UiLine $issuesText }
}

function Write-NetworkReport {
  param(
    [Parameter(Mandatory)]$Summary,
    [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Interfaces,
    [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[object]]$Findings,
    [Parameter(Mandatory)]$Config
  )

  Write-ConsoleSummary -Summary $Summary -Findings (ConvertTo-ArrayList -InputObject $Findings) `
    -CustomFields ([ordered]@{
      InterfacesTotal       = $Summary.InterfacesCount
      InterfacesWithGateway = $Summary.InterfacesWithGateway
      InterfacesWithDNS     = $Summary.InterfacesWithDNS
    })
  if ($Config.ConsoleShowInterfaces) {
    Write-ConsoleInterfaces -Interfaces $Interfaces -Config $Config
    Write-ConsoleLine -Text "" -Config $Config
  }
  if ($Config.ConsoleShowIssuesTable) { Write-NetworkIssueTable -Interfaces $Interfaces -Config $Config }
}

# --- Main ---
# Falls back to the defaults for the report, with a finding, when the named file cannot be used.
function Get-NetworkAuditConfig {
  param([Parameter(Mandatory)][System.Collections.IDictionary]$Bound, [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[object]]$Findings)

  try {
    return [pscustomobject]@{ Config = Import-NetworkConfig -Path ([string]$Bound['JsonPath']) -CommonPath ([string]$Bound['ConfigPath']); Usable = $true }
  } catch {
    Add-Finding -FindingList $Findings -Code 'NET-ConfigUnusable' -Severity 'High' -Message $_.Exception.Message
    return [pscustomobject]@{ Config = Get-DefaultConfig; Usable = $false }
  }
}

# Returns $false when the query failed; an empty answer is a finding of its own.
function Test-NetworkQueryAnswered {
  param([Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Interfaces, [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[object]]$Findings)

  if (@($Findings | Where-Object { $_.Code -eq 'NET-QueryFailed' }).Count -gt 0) { return $false }
  if ($Interfaces.Count -eq 0) {
    Add-Finding -FindingList $Findings -Code 'NET-NoInterface' -Severity 'High' -Message 'No connected network interface was found.'
  }
  return $true
}

function Get-NetworkSummary {
  param([Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Interfaces)

  [pscustomobject]@{
    ComputerName          = $env:COMPUTERNAME
    InterfacesCount       = $Interfaces.Count
    InterfacesWithGateway = @($Interfaces | Where-Object { $_.IPv4Gateway -or $_.IPv6Gateway }).Count
    InterfacesWithDNS     = @($Interfaces | Where-Object { $_.DnsServers }).Count
    Timestamp             = Get-Date
  }
}

function Invoke-NetworkConfigAudit {
  param([Parameter(Mandatory)][System.Collections.IDictionary]$Bound, [Parameter(Mandatory)][string]$Mode, [switch]$Strict)

  $findings = Get-FindingsList
  if ($Mode -eq 'Remediate') {
    Add-Finding -FindingList $findings -Code 'NET-ModeDowngradeToAudit' -Severity 'Medium' -Message 'Remediate mode is not supported by this script; nothing was changed.'
  }
  $settings = Get-NetworkAuditConfig -Bound $Bound -Findings $findings
  $interfaces = @(Get-NetworkInterfaceRow -IncludeHidden:([bool]$Bound['IncludeHidden']) -Config $settings.Config -Findings $findings)
  $answered = Test-NetworkQueryAnswered -Interfaces $interfaces -Findings $findings
  Add-NetworkInterfaceFinding -Interfaces $interfaces -Findings $findings

  $summary = Get-NetworkSummary -Interfaces $interfaces
  if ($Bound['ExportPath']) { Invoke-ReportExport -FindingList $findings -Export { Export-NetworkReport -Path $Bound['ExportPath'] -Summary $summary -Interfaces $interfaces } }
  if (-not $Bound['Quiet'] -and $settings.Config.ConsoleSummary) { Write-NetworkReport -Summary $summary -Interfaces $interfaces -Findings $findings -Config $settings.Config }

  # V2 output contract
  $resultToken = Get-OpenFindingResultToken -Findings $findings -Strict:$Strict -Failed:(-not ($settings.Usable -and $answered))
  return Get-V2ResultObject -ScriptName '29-Network-Config-Audit.ps1' -Mode $Mode -Result $resultToken -Findings (ConvertTo-ObjectArray -InputObject $findings) -Summary $summary -Metadata @{ Interfaces = $interfaces }
}

$v2Result = Invoke-NetworkConfigAudit -Bound $PSBoundParameters -Mode $Mode -Strict:$Strict
Write-ResultObject -ResultObject $v2Result -OutputFormat $OutputFormat -OutputPath $OutputPath
if ($PassThru) { $v2Result }
$resultToken = $v2Result.Result
exit (Get-V2ExitCode -Result $resultToken)
