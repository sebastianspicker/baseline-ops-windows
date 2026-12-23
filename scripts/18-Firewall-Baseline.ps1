#Requires -RunAsAdministrator
#requires -version 5.1
<#
.SYNOPSIS
  Audits and optionally remediates a Windows Firewall baseline (profiles, logging, and selected local firewall rules) using a JSON catalog or built-in defaults.
.DESCRIPTION
  This script evaluates a baseline in three areas:
  1) Firewall profiles (Domain/Private/Public): enabled state, default inbound/outbound actions, notifications, and logging settings.
  2) Risky inbound local rules: finds inbound rules in a chosen local policy store and flags/disables rules whose DisplayName matches configured wildcard patterns.
  3) Baseline ensure-rules: verifies required rules exist in the chosen local policy store and match key properties (direction/action/enabled/profile/port filters). Missing or drifting rules can be created/updated.
  The script supports two modes:
  - Audit (default): detects drift and reports findings.
  - Remediate (-Mode Remediate): applies changes to match the baseline, using ShouldProcess (supports -WhatIf / -Confirm).
  Output design:
  - Pipeline output: one v2 result object, only with -PassThru.
  - Console output: prints a summary and optional colorized findings.
  Catalog loading order:
  - If -CatalogPath is provided and valid, it is used.
  - Otherwise, if -ConfigPath is provided and contains Firewall.CatalogPath, that catalog is used.
  - Otherwise, built-in defaults are used.
.PARAMETER CatalogPath
  Path to a baseline catalog JSON file.
  If provided, this takes precedence over -ConfigPath.
.PARAMETER Strict
  If set, drift is treated as non-compliant.
  If not set, drift is reported but the compliance result is less strict (see Notes on event IDs).
.PARAMETER ConfigPath
  Path to a configuration JSON file that may contain:
    { "Firewall": { "CatalogPath": "[configured path]" } }
  Used only when -CatalogPath is not provided or cannot be loaded.
.PARAMETER LocalPolicyStore
  The local firewall policy store to read/modify.
  Typical use is the default local persistent store; other stores can be targeted as needed.
.PARAMETER EventSource
  Event source name used when writing the health event to the Windows Event Log.
.PARAMETER EventLogName
  Event log name (for example "Application") where the health event is written.
.PARAMETER ConsoleSummary
  If set (default), prints a readable summary and colorized findings to the console host.
  If not set, no console summary is printed (pipeline output still occurs).
.PARAMETER ShowOkInConsole
  If set, the console summary also includes a list of OK items.
  By default, the console focuses on Changed/Drift/Error/Note.
.INPUTS
  None. You can't pipe input objects to this script.
.PARAMETER Mode
  Execution mode. 'Audit' reports only; 'Remediate' applies changes.
  In Remediate mode, the script attempts to apply the baseline:
  update profiles, disable targeted inbound rules, and create/update ensure-rules.
  Use -WhatIf to preview changes without applying them.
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
  With -PassThru one v2 result object. Its Metadata.Results lists every checked item with these properties:
    - Time:       ISO-like timestamp (local time) when the item was produced.
    - Category:   Profile | InboundRuleDisable | EnsureRule | Catalog | Runtime
    - Target:     Logical target (e.g., profile name, pattern, or rule identifier).
    - Status:     OK | Drift | Changed | Error | Note
    - Message:    Short human-readable message describing the outcome.
    - Detail:     Optional additional detail (e.g., which properties drifted).
    - Name:       Optional firewall rule Name (internal identifier).
    - DisplayName:Optional firewall rule DisplayName (user-facing title).
.NOTES
  Safety and change control:
  - Remediation is guarded by ShouldProcess; use -WhatIf for a dry run and -Confirm for interactive approval.
  Scope:
  - This script targets a selected local policy store only. It is not intended to modify centrally managed policies.
  Health event semantics:
  - Writes an event indicating overall status:
    - 4800 indicates no errors and (when not strict) drift does not force a warning state.
    - 4810 indicates drift and/or errors (and in strict mode, any drift is considered non-compliant).
  Exit codes:
  - 0 = OK, 2 = WARN, 1 = FAIL.
.EXAMPLE
  # Audit using built-in defaults (no changes)
  .\18-Firewall-Baseline.ps1
.EXAMPLE
  # Audit using an explicit catalog JSON
  .\scripts\18-Firewall-Baseline.ps1 -CatalogPath .\examples\configs\firewall-baseline.json
.EXAMPLE
  # Remediate using a catalog, preview only (no changes applied)
  .\scripts\18-Firewall-Baseline.ps1 -CatalogPath .\examples\configs\firewall-baseline.json -Mode Remediate -WhatIf
.EXAMPLE
  # Remediate using config-driven catalog path, suppress console summary, export results to CSV
  $result = .\18-Firewall-Baseline.ps1 -ConfigPath $ConfigPath -Mode Remediate -ConsoleSummary:$false -PassThru
  $result.Metadata.Results | Export-Csv -NoTypeInformation -Path $OutputPath
.EXAMPLE
  # Audit, then filter only drift/error items for automation
  $result = .\18-Firewall-Baseline.ps1 -PassThru
  $result.Metadata.Results | Where-Object { $_.Status -in @('Drift','Error') } | ConvertTo-Json -Depth 5
#>
[CmdletBinding(SupportsShouldProcess=$true, ConfirmImpact='Medium')]
param(
  [string]$CatalogPath,
  [switch]$Strict,
  [string]$ConfigPath,
  [ValidateSet('PersistentStore','LocalHost','StaticServiceStore','ConfigurableServiceStore')]
  [string]$LocalPolicyStore = 'PersistentStore',
  [string]$EventSource = 'Win-Firewall-Baseline',
  [string]$EventLogName = 'Application',
  # Formatted console output. Pipeline output remains structured.
  [bool]$ConsoleSummary = $true,
  # Show verbose "OK" items in the console summary.
  [switch]$ShowOkInConsole
,
  [ValidateSet('Audit','Remediate')][string]$Mode = 'Audit',
  [ValidateSet('Console','Json','Csv','None')][string]$OutputFormat = 'Console',
  [string]$OutputPath,
  [switch]$PassThru,
  [switch]$Quiet,
  [switch]$NoColor
)
. (Join-Path $PSScriptRoot '_lib/Bootstrap.ps1')
function Initialize-Capability18Runtime {
  param($EntryBoundParameters)
  $RunState = @{
    LocalPolicyStore = $LocalPolicyStore
  }
Import-Module (Join-Path $script:LibPath 'Common.psm1') -Force -DisableNameChecking
Import-Module (Join-Path $script:LibPath 'Output.psm1') -Force
Import-Module (Join-Path $script:LibPath 'EventLog.psm1') -Force
Import-Module (Join-Path $script:LibPath 'Results.psm1') -Force
Import-Module (Join-Path $script:LibPath 'JsonCatalog.psm1') -Force
Import-Module (Join-Path $script:LibPath 'Firewall.psm1') -Force
Import-Module (Join-Path $script:LibPath 'Console.psm1') -Force
Import-Module (Join-Path $script:LibPath Serialization.psm1) -Force
Set-StrictMode -Version Latest
$script:__V2Context = Initialize-V2Context -ScriptName '18-Firewall-Baseline.ps1' -BoundParameters $EntryBoundParameters `
  -Values @{ Mode = $Mode; ConfigPath = $ConfigPath; OutputFormat = $OutputFormat; OutputPath = $OutputPath; PassThru = $PassThru; Strict = $Strict; Quiet = $Quiet; NoColor = $NoColor; DeriveRemediate = $true }
$RunState.Remediate = [bool]$script:__V2Context.Remediate
if ($script:__V2Context.Quiet) { $InformationPreference = 'SilentlyContinue'; $VerbosePreference = 'SilentlyContinue' }
$script:NoColor = [bool]$script:__V2Context.NoColor
$ErrorActionPreference = 'Stop'

$RunState.isWindowsHost = ($env:OS -eq 'Windows_NT')
  $script:RunState = $RunState
}

. Initialize-Capability18Runtime -EntryBoundParameters $PSBoundParameters
if (-not $RunState.isWindowsHost) {
  $summary = [pscustomobject]@{
    ComputerName = $env:COMPUTERNAME
    Timestamp    = Get-Date
    Mode         = $Mode
    Supported    = $false
    Notes        = @('Skipped: this script is only supported on Windows hosts.')
  }
  $unsupportedResult = if ($Strict) { 'FAIL' } else { 'WARN' }
  $result = Get-V2ResultObject -ScriptName '18-Firewall-Baseline.ps1' -Mode $Mode -Result $unsupportedResult -Findings @() -Summary $summary -Metadata @{ UnsupportedHost = $true }
  Write-ResultObject -ResultObject $result -OutputFormat $OutputFormat -OutputPath $OutputPath
  if ($PassThru) { $result }
  exit (Get-V2ExitCode -Result $unsupportedResult)
}

# -------------------------
# Console UI helpers (no pipeline output)
# -------------------------
function Get-StatusColor {
  [CmdletBinding()]
  param([Parameter(Mandatory)][ValidateSet('OK','Drift','Changed','Error','Note')][string]$Status)
  switch ($Status) {
    'OK'      { [ConsoleColor]::Green; break }
    'Changed' { [ConsoleColor]::Cyan; break }
    'Note'    { [ConsoleColor]::DarkGray; break }
    'Drift'   { [ConsoleColor]::Yellow; break }
    'Error'   { [ConsoleColor]::Red; break }
  }
}
function Write-UiItem {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)]$Item
  )
  $color = Get-StatusColor -Status $Item.Status
  $left  = ("[{0}] {1}/{2}" -f $Item.Status, $Item.Category, $Item.Target)
  $msg   = $Item.Message
  if (-not [string]::IsNullOrWhiteSpace($Item.DisplayName)) { $msg += " | " + $Item.DisplayName }
  if (-not [string]::IsNullOrWhiteSpace($Item.Detail))      { $msg += " | " + $Item.Detail }
  Write-UiLine ("- " + $left + ": " + $msg) -ForegroundColor $color
}
# -------------------------
# Generic helpers
# -------------------------
function Initialize-FirewallBaselineCatalog {
  param([hashtable]$RunState)
. (Join-Path $PSScriptRoot 'internal/18-Firewall-Baseline.helpers.ps1')
# -------------------------
# Default catalog (built-in)
# -------------------------
$RunState.DefaultCatalog = ConvertFrom-Json @"
{
  "Profiles": {
    "Domain":  { "Enabled": true, "DefaultInbound": "Block", "DefaultOutbound": "Allow", "NotifyOnListen": false, "LogDropped": true, "LogAllowed": false, "LogMaxSizeKB": 16384, "LogFile": "%systemroot%\\system32\\LogFiles\\Firewall\\pfirewall_domain.log" },
    "Private": { "Enabled": true, "DefaultInbound": "Block", "DefaultOutbound": "Allow", "NotifyOnListen": false, "LogDropped": true, "LogAllowed": false, "LogMaxSizeKB": 16384, "LogFile": "%systemroot%\\system32\\LogFiles\\Firewall\\pfirewall_private.log" },
    "Public":  { "Enabled": true, "DefaultInbound": "Block", "DefaultOutbound": "Allow", "NotifyOnListen": false, "LogDropped": true, "LogAllowed": false, "LogMaxSizeKB": 16384, "LogFile": "%systemroot%\\system32\\LogFiles\\Firewall\\pfirewall_public.log" }
  },
  "DisableInboundByNameLike": [
    "Remote Desktop*",
    "Remote Assistance*",
    "File and Printer Sharing*",
    "Windows Remote Management*",
    "PowerShell Remoting*"
  ],
  "EnsureRules": [
    {
      "Name": "Baseline-Outbound-Block-SMB-445-PrivPub",
      "DisplayName": "Baseline Outbound Block SMB (Private+Public)",
      "Group": "Baseline",
      "Direction": "Outbound",
      "Action": "Block",
      "Protocol": "TCP",
      "RemotePort": "445",
      "Profile": [ "Private", "Public" ],
      "Enabled": true,
      "Description": "Blocks outbound SMB to reduce lateral movement on non-domain profiles"
    },
    {
      "Name": "Baseline-Outbound-Block-LegacySMB-137-139-PrivPub",
      "DisplayName": "Baseline Outbound Block Legacy SMB (137-139) (Private+Public)",
      "Group": "Baseline",
      "Direction": "Outbound",
      "Action": "Block",
      "Protocol": "TCP",
      "RemotePort": "137-139",
      "Profile": [ "Private", "Public" ],
      "Enabled": true
    }
  ]
}
"@
}
. Initialize-FirewallBaselineCatalog -RunState $RunState
# -------------------------
# Main
# -------------------------
function Invoke-Capability18MainPhase01 {
  param([hashtable]$RunState)
  $RunState.start = Get-Date
  $isAdmin = Test-IsAdmin
  $script:Findings = Get-FindingsList
  $results = [System.Collections.Generic.List[object]]::new()
  if (-not $isAdmin) {
    $results.Add((Get-ResultItem -Category Runtime -Target "Elevation" -Status Note -Message "Not elevated: remediation may fail"))
  }
  try {
    $cat = Get-EffectiveCatalog -CatalogPath $CatalogPath -ConfigPath $ConfigPath -DefaultCatalog $RunState.DefaultCatalog
    $cat = Ensure-CatalogDefaults -Catalog $cat -DefaultCatalog $RunState.DefaultCatalog
    $null = Ensure-EventSource -Source $EventSource -LogName $EventLogName -Mode $Mode -WhatIf:$WhatIfPreference
  } catch {
    $cat = $null
    $results.Add((Get-ResultItem -Category Catalog -Target 'Catalog' -Status Error -Message 'Nothing was checked or changed' -Detail $_.Exception.Message))
  }
}
function Invoke-Capability18MainPhase02 {
  param([hashtable]$RunState)
  if ($null -eq $cat) { return }
  foreach ($n in 'Domain', 'Private', 'Public') {
    $results.AddRange(@(Update-FirewallProfile -Name $n -Definition $cat.Profiles.$n -Apply:$RunState.Remediate -DecisionContext $script:FirewallDecisionContext))
  }
  $results.AddRange(@(Update-InboundRulesByName -Patterns @($cat.DisableInboundByNameLike) -PolicyStore $RunState.LocalPolicyStore -Apply:$RunState.Remediate -DecisionContext $script:FirewallDecisionContext))
  foreach ($rule in @($cat.EnsureRules)) {
    $results.AddRange(@(Update-BaselineRule -Definition $rule -PolicyStore $RunState.LocalPolicyStore -Apply:$RunState.Remediate -DecisionContext $script:FirewallDecisionContext))
  }
}
function Invoke-Capability18MainPhase03 {
  param([hashtable]$RunState)
  Add-FirewallFindings -Results $results -FindingList $script:Findings
  $RunState.duration = (New-TimeSpan -Start $RunState.start -End (Get-Date))
  $RunState.hasError = @($results | Where-Object { $_.Status -eq 'Error' }).Count -gt 0
  $RunState.hasDrift = @($results | Where-Object { $_.Status -eq 'Drift' }).Count -gt 0
}
function Invoke-Capability18MainPhase04 {
  param([hashtable]$RunState)
  $ok = (-not $RunState.hasError) -and (-not ($Strict -and $RunState.hasDrift))
  $eventId = if ($ok) { 4800 } else { 4810 }
  $level   = if ($ok) { 'Information' } else { 'Warning' }
  # Compact event message; no formatting.
  $eventSummary = "Mode={0}; Elevated={1}; PolicyStore={2}; Changed={3}; Drift={4}; Errors={5}; Duration={6}" -f `
    ($(if ($RunState.Remediate) { 'Remediate' } else { 'Audit' })), $isAdmin, $RunState.LocalPolicyStore, `
    (@($results | Where-Object { $_.Status -eq 'Changed' }).Count), `
    (@($results | Where-Object { $_.Status -eq 'Drift' }).Count), `
    (@($results | Where-Object { $_.Status -eq 'Error' }).Count), `
    ([string]$RunState.duration)
  Write-HealthEvent -Id $eventId -Message $eventSummary -Level $level -Source $EventSource -LogName $EventLogName
}
function Invoke-Capability18MainPhase05 {
  param([hashtable]$RunState)
  if ($ConsoleSummary) {
    $summaryObj = [pscustomobject]@{ ComputerName = $env:COMPUTERNAME; Mode = $Mode; Duration = $RunState.duration }
    $findingsAL = ConvertTo-ArrayList -InputObject $script:Findings
    Write-ConsoleSummary -Summary $summaryObj -Findings $findingsAL `
      -CustomFields ([ordered]@{
        Mode        = $(if ($RunState.Remediate) { 'Remediate' } else { 'Audit' })
        Strict      = $Strict
        Elevated    = $isAdmin
        PolicyStore = $RunState.LocalPolicyStore
        Changed     = @($results | Where-Object { $_.Status -eq 'Changed' }).Count
        Drift       = @($results | Where-Object { $_.Status -eq 'Drift' }).Count
        Errors      = @($results | Where-Object { $_.Status -eq 'Error' }).Count
        Duration    = [string]$RunState.duration
      })
    # Show important items (non-OK, top 25)
    $items = @($results.ToArray())
    $top = $items | Where-Object { $_.Status -in @('Error','Drift','Changed','Note') }
    if (@($top).Count -gt 0) {
      Write-UiHeader -Text "Findings (top 25)"
      $top | Select-Object -First 25 | ForEach-Object { Write-UiItem -Item $_ }
    }
    # Show OK items if requested
    if ($ShowOkInConsole) {
      $okItems = $items | Where-Object { $_.Status -eq 'OK' }
      if (@($okItems).Count -gt 0) {
        Write-UiHeader -Text "OK items (top 25)"
        ($okItems | Select-Object -First 25) | ForEach-Object { Write-UiItem -Item $_ }
      }
    }
  }
}
function Invoke-Capability18Main {
  param([hashtable]$RunState)
  . Invoke-Capability18MainPhase01 -RunState $RunState
  . Invoke-Capability18MainPhase02 -RunState $RunState
  . Invoke-Capability18MainPhase03 -RunState $RunState
  . Invoke-Capability18MainPhase04 -RunState $RunState
  . Invoke-Capability18MainPhase05 -RunState $RunState
}
$script:FirewallDecisionContext = $PSCmdlet
. Invoke-Capability18Main -RunState $RunState
# V2 output contract
function Get-Capability18ResultToken {
  return (Get-OpenFindingResultToken -Findings $script:Findings -Strict:$Strict -Failed:([bool]$RunState.hasError))
}
$resultToken = Get-Capability18ResultToken
$v2Result = Get-V2ResultObject -ScriptName '18-Firewall-Baseline.ps1' -Mode $Mode -Result $resultToken -Findings (ConvertTo-ObjectArray -InputObject $script:Findings) -Summary ([pscustomobject]@{ ComputerName = $env:COMPUTERNAME; Mode = $Mode; Duration = $RunState.duration }) -Metadata @{ Results = @($results.ToArray()) }
Write-ResultObject -ResultObject $v2Result -OutputFormat $OutputFormat -OutputPath $OutputPath
if ($PassThru) { $v2Result }
exit (Get-V2ExitCode -Result $resultToken)
