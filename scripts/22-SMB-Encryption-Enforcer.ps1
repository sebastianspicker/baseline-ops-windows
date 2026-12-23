#Requires -RunAsAdministrator
#requires -version 5.1
<#
.SYNOPSIS
Enforces SMB encryption on a Windows host (server-wide or per share) and optionally enforces encrypted outbound SMB connections on the client.

.DESCRIPTION
This script is a safe-by-default SMB encryption enforcer and auditor designed for interactive use and automation.

It supports two v2 execution modes:
- Audit: Reads current SMB server/client/share settings and produces a single structured result object. No changes are made.
- Remediate: Applies SMB encryption changes. The remediation target is controlled by -RemediationScope.

Optional enforcement/hardening:
- ApplyClientRequireEncryption forces outbound SMB connections from this client to require encryption. This can break access to SMB targets
  that do not support SMB encryption.
- EnableRejectUnencryptedAccess hardens the SMB server so that clients that do not support encryption are denied access to encrypted shares.

Configuration can be supplied through an optional JSON file. Parameters explicitly passed to the script always override JSON values. A JSON file can never switch the script to Remediate.
A file that is given but cannot be used (missing, empty, invalid, unknown setting or value) ends the run as FAIL before any change.

Each change asks for confirmation and is read back; it counts as changed only when the readback shows it.

Output behavior (important):
- Pipeline output: The script emits exactly one structured object at the end (ideal for Export-Csv / ConvertTo-Json / Where-Object).
- Console output: A human-readable summary is printed separately (no pipeline pollution).

.PARAMETER Mode
Selects v2 execution mode:
- Audit     : No changes. Report-only.
- Remediate : Applies changes based on -RemediationScope.

Default: Audit

.PARAMETER RemediationScope
Selects what remediation should target when -Mode Remediate is used:
- ServerGlobal : Enforce server-wide SMB encryption. Optionally also enables encryption on the specified shares.
- ShareOnly    : Enforce SMB encryption only on the specified shares.

Default: ServerGlobal

.PARAMETER ShareName
One or more SMB share names to target.

Behavior depends on Mode/RemediationScope:
- Mode Audit: If provided, those shares are included in the report.
- Mode Remediate + RemediationScope ServerGlobal: If provided, those shares are additionally set to EncryptData=True (optional but recommended for clarity).
- Mode Remediate + RemediationScope ShareOnly: Required. Those shares are set to EncryptData=True.

If a specified share does not exist, the run ends as FAIL before any change. Wildcards are not accepted.

.PARAMETER ApplyClientRequireEncryption
When set, configures the SMB client so that outbound SMB connections require encryption.

Warning: This may prevent connections to SMB servers/NAS devices that cannot negotiate SMB encryption.

.PARAMETER EnableRejectUnencryptedAccess
When set, configures the SMB server to reject clients that cannot use encryption when accessing encrypted shares.

Warning: This can block legacy clients or devices that do not support SMB encryption.

.PARAMETER Force
Skips the confirmation prompts, unless -Confirm is given, and passes -Force to the SMB cmdlets.

Use this for unattended execution, but prefer testing with -WhatIf first.

.PARAMETER JsonPath
Path to an optional JSON configuration file supplied with $JsonPath.

Supported JSON keys:
- Mode (string): Audit | AuditOnly. Remediate, ServerGlobal and ShareOnly are ignored with a warning (ServerGlobal and ShareOnly still set RemediationScope); only -Mode Remediate on the command line enables remediation.
- RemediationScope (string): ServerGlobal | ShareOnly
- ShareName (string or array of strings)
- ApplyClientRequireEncryption (boolean or string: true/false/yes/no/1/0)
- EnableRejectUnencryptedAccess (boolean or string)
- Force is ignored with a warning; only -Force on the command line skips confirmation prompts.

A missing, empty or invalid file, an unknown setting and an unknown value end the run as FAIL.

.INPUTS
None. This script does not accept pipeline input.


.PARAMETER ConfigPath
  Same as -JsonPath. Pass only one of the two.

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
System.Management.Automation.PSCustomObject

The script outputs one object with (at minimum) the following high-level fields:
- ComputerName
- Mode
- ShareName
- ServerEncryptData_Before / After
- ServerRejectUnencryptedAccess_Before / After (if supported)
- ClientRequireEncryption_Before / After (if supported)
- ShareEncryptData_Before / After (arrays of Name/EncryptData pairs when ShareName is specified)
- Changes (Status, what changed, which shares changed)
- Started / Finished (timestamps)

.NOTES
Requirements and assumptions:
- Must be run elevated (Administrator), because SMB configuration changes require administrative privileges.
- Uses -WhatIf / -Confirm (SupportsShouldProcess) to support safe execution and change simulation.
- Console formatting is produced via Write-UiLine / Write-Information and is intentionally separated from pipeline output.

.EXAMPLE
# Report current SMB encryption settings (no changes)
.\22-SMB-Encryption-Enforcer.ps1

.EXAMPLE
# Audit only, but include specific shares in the report
.\22-SMB-Encryption-Enforcer.ps1 -Mode Audit -ShareName 'Public','Finance'

.EXAMPLE
# Enforce server-wide SMB encryption (preview changes)
.\22-SMB-Encryption-Enforcer.ps1 -Mode Remediate -RemediationScope ServerGlobal -WhatIf

.EXAMPLE
# Enforce server-wide SMB encryption and harden server to reject unencrypted-capability clients
.\22-SMB-Encryption-Enforcer.ps1 -Mode Remediate -RemediationScope ServerGlobal -EnableRejectUnencryptedAccess -Force

.EXAMPLE
# Enforce encryption only for selected shares (staged rollout)
.\22-SMB-Encryption-Enforcer.ps1 -Mode Remediate -RemediationScope ShareOnly -ShareName 'Finance','HR' -Force

.EXAMPLE
# Enforce share encryption and require encryption for outbound SMB from this machine (high impact; test first)
.\22-SMB-Encryption-Enforcer.ps1 -Mode Remediate -RemediationScope ShareOnly -ShareName 'Finance' -ApplyClientRequireEncryption -WhatIf

.EXAMPLE
# Use a JSON config as defaults (script parameters override JSON when specified)
.\22-SMB-Encryption-Enforcer.ps1 -JsonPath $JsonPath -Mode Audit
#>


[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
  [ValidateSet('Audit','Remediate')]
  [string]$Mode = 'Audit',

  [ValidateSet('ServerGlobal','ShareOnly')]
  [string]$RemediationScope = 'ServerGlobal',

  [string[]]$ShareName,

  [switch]$ApplyClientRequireEncryption,

  [switch]$EnableRejectUnencryptedAccess,

  [switch]$Force,

  [string]$JsonPath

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
function Initialize-Capability22Runtime {
  param($EntryBoundParameters)
  $RunState = @{
    ApplyClientRequireEncryption = $ApplyClientRequireEncryption
    EnableRejectUnencryptedAccess = $EnableRejectUnencryptedAccess
    Force = $Force
    Mode = $Mode
    RemediationScope = $RemediationScope
    ShareName = $ShareName
  }
Import-Module (Join-Path $script:LibPath 'Output.psm1') -Force
Import-Module (Join-Path $script:LibPath 'Common.psm1') -Force -DisableNameChecking
Import-Module (Join-Path $script:LibPath 'Results.psm1') -Force
Import-Module (Join-Path $script:LibPath 'JsonCatalog.psm1') -Force
Import-Module (Join-Path $script:LibPath 'External.psm1') -Force -DisableNameChecking
Import-Module (Join-Path $script:LibPath 'Console.psm1') -Force
Import-Module (Join-Path $script:LibPath Serialization.psm1) -Force
. (Join-Path $PSScriptRoot 'internal/22-SMB-Encryption-Enforcer.failures.ps1')
. (Join-Path $PSScriptRoot 'internal/22-SMB-Encryption-Enforcer.config.ps1')
. (Join-Path $PSScriptRoot 'internal/22-SMB-Encryption-Enforcer.remediation.ps1')


Set-StrictMode -Version Latest
$script:__V2Context = Initialize-V2Context -ScriptName '22-SMB-Encryption-Enforcer.ps1' -BoundParameters $EntryBoundParameters `
  -Values @{ Mode = $RunState.Mode; ConfigPath = $ConfigPath; OutputFormat = $OutputFormat; OutputPath = $OutputPath; PassThru = $PassThru; Strict = $Strict; Quiet = $Quiet; NoColor = $NoColor; DeriveRemediate = $false }
if ($script:__V2Context.Quiet) { $InformationPreference = 'SilentlyContinue'; $VerbosePreference = 'SilentlyContinue' }
$script:NoColor = [bool]$script:__V2Context.NoColor
$ErrorActionPreference = 'Stop'
if ($Force -and -not $EntryBoundParameters.ContainsKey('Confirm')) { $ConfirmPreference = 'None' }

$RunState.isWindowsHost = ($env:OS -eq 'Windows_NT')
  $script:RunState = $RunState
}

. Initialize-Capability22Runtime -EntryBoundParameters $PSBoundParameters
if (-not $RunState.isWindowsHost) {
  $summary = [pscustomobject]@{
    ComputerName = $env:COMPUTERNAME
    Timestamp    = Get-Date
    Mode         = $RunState.Mode
    Supported    = $false
    Notes        = @('Skipped: this script is only supported on Windows hosts.')
  }
  $unsupportedResult = if ($Strict) { 'FAIL' } else { 'WARN' }
  $RunState.result = Get-V2ResultObject -ScriptName '22-SMB-Encryption-Enforcer.ps1' -Mode $RunState.Mode -Result $unsupportedResult -Findings @() -Summary $summary -Metadata @{ UnsupportedHost = $true }
  Write-ResultObject -ResultObject $RunState.result -OutputFormat $OutputFormat -OutputPath $OutputPath
  if ($PassThru) { $RunState.result }
  exit (Get-V2ExitCode -Result $unsupportedResult)
}

# -------------------------
# Helpers
# -------------------------

function Format-Bool {
  param($Value)
  if ($null -eq $Value) { return 'n/a' }
  if ([bool]$Value) { return 'True' }
  return 'False'
}


function Write-PrettySettingChange {
  param(
    [Parameter(Mandatory)][string]$Label,
    $Before,
    $After,
    [switch]$Supported
  )

  if (-not $Supported) {
    Write-KeyValue -Key $Label -Value 'n/a (not supported on this OS/build)' -ValueColor 'Warning'
    return
  }

  $b = Format-Bool $Before
  $a = Format-Bool $After

  $changed = ($b -ne $a)
  $color = if ($changed) { [ConsoleColor]::Yellow } else { [ConsoleColor]::Gray }

  Write-UiLine -Text ('{0,-32}: ' -f $Label) -Color ([ConsoleColor]::DarkGray) -NoNewline
  Write-UiLine -Text ('{0} -> {1}' -f $b, $a) -Color $color
}

function Set-Capability22Result {
  param([hashtable]$RunState)
$shareNames = Get-ArrayOrEmpty -Value $RunState.ShareName
$serverRejectBefore = Get-ValueWhenSupported -Supported $RunState.hasRejectUnencryptedAccess -Value (Get-OptionalProperty $RunState.serverCfgBefore 'RejectUnencryptedAccess')
$serverRejectAfter = Get-ValueWhenSupported -Supported $RunState.hasRejectUnencryptedAccess -Value (Get-OptionalProperty $RunState.serverCfgAfter 'RejectUnencryptedAccess')
$clientRequireBefore = Get-ValueWhenSupported -Supported $RunState.hasClientRequireEncryption -Value (Get-OptionalProperty $RunState.clientCfgBefore 'RequireEncryption')
$clientRequireAfter = Get-ValueWhenSupported -Supported $RunState.hasClientRequireEncryption -Value (Get-OptionalProperty $RunState.clientCfgAfter 'RequireEncryption')
$RunState.result = [pscustomobject]@{
      ComputerName                          = $env:COMPUTERNAME
      Mode                                  = $RunState.Mode
      RemediationScope                      = $RunState.RemediationScope
      ShareName                             = $shareNames

      ApplyClientRequireEncryption          = [bool]$RunState.ApplyClientRequireEncryption
      EnableRejectUnencryptedAccess         = [bool]$RunState.EnableRejectUnencryptedAccess
      Force                                 = [bool]$RunState.Force
      WhatIf                                = [bool]$WhatIfPreference
      JsonPath                              = $JsonPath

      Started                               = $RunState.start
      Finished                              = Get-Date

      ServerEncryptData_Before              = Get-OptionalProperty $RunState.serverCfgBefore 'EncryptData'
      ServerEncryptData_After               = Get-OptionalProperty $RunState.serverCfgAfter  'EncryptData'

      ServerRejectUnencryptedAccess_Before  = $serverRejectBefore
      ServerRejectUnencryptedAccess_After   = $serverRejectAfter

      ShareEncryptData_Before               = @($RunState.sharesBefore | Select-Object Name, EncryptData)
      ShareEncryptData_After                = @($RunState.sharesAfter | Select-Object Name, EncryptData)

      ClientRequireEncryption_Before        = $clientRequireBefore
      ClientRequireEncryption_After         = $clientRequireAfter

      Changes                               = [pscustomobject]@{
        Status                               = $RunState.changes.Status
        ServerEncryptDataChanged             = [bool]$RunState.changes.ServerEncryptDataChanged
        ServerRejectUnencryptedAccessChanged = [bool]$RunState.changes.ServerRejectUnencryptedAccessChanged
        ClientRequireEncryptionChanged       = [bool]$RunState.changes.ClientRequireEncryptionChanged
        SharesChanged                        = @($RunState.changes.SharesChanged)
        ShareCountTargeted                   = [int]$RunState.changes.ShareCountTargeted
      }
    }
}
function Get-ValueWhenSupported {
  param([bool]$Supported, $Value)
  if ($Supported) { return $Value }
  return $null
}
function Get-ArrayOrEmpty {
  param([AllowNull()]$Value)
  if ($null -eq $Value) { return @() }
  return @($Value)
}

function Write-Capability22Summary {
  param([hashtable]$RunState)
$summaryObj = [pscustomobject]@{ ComputerName = $RunState.result.ComputerName; StartTime = $RunState.result.Started; EndTime = $RunState.result.Finished }
    $findingsAL = ConvertTo-ArrayList -InputObject $script:Findings
    Write-ConsoleSummary -Summary $summaryObj -Findings $findingsAL `
      -CustomFields ([ordered]@{
        Mode             = $RunState.result.Mode
        WhatIf           = (Format-Bool $RunState.result.WhatIf)
        Force            = (Format-Bool $RunState.result.Force)
        Status           = $RunState.result.Changes.Status
        'Shares targeted' = $RunState.result.Changes.ShareCountTargeted
      })
    # Server / Client section
    Write-UiLine ''
    Write-UiLine -Text 'Server / Client' -Color ([ConsoleColor]::Cyan)
    Write-UiLine -Text ('-' * 46) -Color ([ConsoleColor]::DarkGray)
    Write-PrettySettingChange -Label 'Server EncryptData' `
      -Before $RunState.result.ServerEncryptData_Before -After $RunState.result.ServerEncryptData_After -Supported:$true
    Write-PrettySettingChange -Label 'Server RejectUnencryptedAccess' `
      -Before $RunState.result.ServerRejectUnencryptedAccess_Before -After $RunState.result.ServerRejectUnencryptedAccess_After -Supported:$RunState.hasRejectUnencryptedAccess
    Write-PrettySettingChange -Label 'Client RequireEncryption' `
      -Before $RunState.result.ClientRequireEncryption_Before -After $RunState.result.ClientRequireEncryption_After -Supported:$RunState.hasClientRequireEncryption
    # Shares changed
    if (@($RunState.result.Changes.SharesChanged).Count -gt 0) {
      Write-KeyValue -Key 'Shares changed' -Value (@($RunState.result.Changes.SharesChanged) -join ', ') -ValueColor ([ConsoleColor]::Yellow)
    } else {
      Write-KeyValue -Key 'Shares changed' -Value 'none' -ValueColor ([ConsoleColor]::Gray)
    }
}

$script:Findings = Get-FindingsList

function Set-Capability22Settings {
  param($EntryBoundParameters, [hashtable]$RunState)

  $settings = Get-SmbSettings -JsonPath $JsonPath -ConfigPath $ConfigPath
  foreach ($name in 'RemediationScope','ShareName') {
    if (-not $EntryBoundParameters.ContainsKey($name)) { $RunState[$name] = $settings.$name }
  }
  foreach ($name in 'ApplyClientRequireEncryption','EnableRejectUnencryptedAccess') {
    if (-not $EntryBoundParameters.ContainsKey($name) -and $settings.$name) { $RunState[$name] = $true }
  }
}

function Read-Capability22State {
  param([hashtable]$RunState)

  Require-Admin
  foreach ($noun in 'SmbServerConfiguration','SmbShare','SmbClientConfiguration') {
    [void](Ensure-Cmdlet "Get-$noun")
    [void](Ensure-Cmdlet "Set-$noun")
  }
  $RunState.serverCfgBefore = Get-SmbConfigurationObject -Kind Server
  $RunState.clientCfgBefore = Get-SmbConfigurationObject -Kind Client
  $RunState.hasRejectUnencryptedAccess = [bool]$RunState.serverCfgBefore.PSObject.Properties['RejectUnencryptedAccess']
  $RunState.hasClientRequireEncryption = [bool]$RunState.clientCfgBefore.PSObject.Properties['RequireEncryption']
  $RunState.sharesBefore = @(Resolve-SmbShares -Names $RunState.ShareName)
  if ($RunState.Mode -eq 'Remediate' -and $RunState.RemediationScope -eq 'ShareOnly' -and $RunState.sharesBefore.Count -eq 0) {
    throw 'Mode Remediate with RemediationScope=ShareOnly requires at least one -ShareName.'
  }
}

function Get-Capability22UnsupportedFeature {
  param([hashtable]$RunState)

  if ($RunState.EnableRejectUnencryptedAccess -and -not $RunState.hasRejectUnencryptedAccess) {
    return 'RejectUnencryptedAccess is not available on this OS/build. Cannot enable it.'
  }
  if ($RunState.ApplyClientRequireEncryption -and -not $RunState.hasClientRequireEncryption) {
    return 'Client RequireEncryption is not available on this OS/build. Cannot enable it.'
  }
  return $null
}

function Add-Capability22Failure {
  param([hashtable]$RunState, [string]$Code, [string]$Message)

  $RunState.changes.Status = 'FAILED'
  Add-Finding -FindingList $script:Findings -Code $Code -Severity 'Critical' -Message $Message
}

function Complete-Capability22Run {
  param([hashtable]$RunState)

  if ($RunState.Mode -eq 'Remediate') {
    try { Invoke-SmbEncryptionRemediation -RunState $RunState }
    catch { Add-Capability22Failure -RunState $RunState -Code 'SMB-RemediationFailed' -Message ("SMB remediation failed: {0}" -f $_.Exception.Message) }
    Set-SmbEncryptionResolvedFindings -RunState $RunState
  }
  $RunState.serverCfgAfter = Get-SmbConfigurationObject -Kind Server
  $RunState.clientCfgAfter = Get-SmbConfigurationObject -Kind Client
  $RunState.sharesAfter = @(Resolve-SmbShares -Names $RunState.ShareName)
  Set-Capability22Result -RunState $RunState
  Write-Capability22Summary -RunState $RunState
}

function Invoke-Capability22Main {
  param($EntryBoundParameters, [hashtable]$RunState)

  $RunState.start = Get-Date
  $RunState.changes = [ordered]@{
    ServerEncryptDataChanged             = $false
    ServerRejectUnencryptedAccessChanged = $false
    ClientRequireEncryptionChanged       = $false
    SharesChanged                        = [System.Collections.Generic.List[string]]::new()
    ShareCountTargeted                   = 0
    Status                               = 'OK'
  }
  try {
    Set-Capability22Settings -EntryBoundParameters $EntryBoundParameters -RunState $RunState
    Read-Capability22State -RunState $RunState
    $RunState.changes.ShareCountTargeted = $RunState.sharesBefore.Count
    $unsupported = Get-Capability22UnsupportedFeature -RunState $RunState
    if ($unsupported) {
      $RunState.failure = New-SmbUnsupportedFeatureFailure -Message $unsupported -Mode $RunState.Mode -FindingList $script:Findings
      $RunState.changes.Status = 'FAILED'
      return
    }
    Invoke-SmbEncryptionAudit -RunState $RunState
    Complete-Capability22Run -RunState $RunState
  } catch {
    Add-Capability22Failure -RunState $RunState -Code 'SMB-RunFailed' -Message ("SMB settings could not be checked: {0}" -f $_.Exception.Message)
    if (-not $RunState.result) { $RunState.result = [pscustomobject]@{ ComputerName = $env:COMPUTERNAME; Mode = $RunState.Mode; Error = $_.Exception.Message } }
  }
}

$RunState.result = $null
$RunState.failure = $null
Invoke-Capability22Main -EntryBoundParameters $PSBoundParameters -RunState $RunState
# V2 output contract
$resultToken = Get-OpenFindingResultToken -Findings $script:Findings -Strict:$Strict -Failed:($RunState.changes.Status -eq 'FAILED')
$v2Result = if ($RunState.failure) { $RunState.failure.Result } else { Get-V2ResultObject -ScriptName '22-SMB-Encryption-Enforcer.ps1' -Mode $RunState.Mode -Result $resultToken -Findings (ConvertTo-ObjectArray -InputObject $script:Findings) -Summary $RunState.result -Metadata @{} }
Write-ResultObject -ResultObject $v2Result -OutputFormat $OutputFormat -OutputPath $OutputPath
if ($PassThru) { $v2Result }
exit (Get-V2ExitCode -Result $resultToken)
