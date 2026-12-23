#requires -version 5.1
<#
.SYNOPSIS
Audit Windows DNS-over-HTTPS (DoH) client configuration.

.DESCRIPTION
Checks the DoH Group Policy, the DoH server templates and the DNS client settings in the registry, verifies that DoH
server endpoints are configured, audits whether plaintext DNS fallback is permitted,
and validates configured resolvers against a list of known DoH-capable servers.

Findings:
- FAIL if DoH is explicitly disabled or prohibited by Group Policy.
- WARN if Group Policy only allows DoH, or a DoH server template permits plaintext fallback.
- WARN if DoH is not configured (EnableAutoDoh absent or 0).
- WARN if a configured DoH name server is not a known DoH-capable resolver.
- INFO when DoH is enabled and resolvers are recognized.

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
.\scripts\52-DoH-Audit.ps1

.EXAMPLE
.\scripts\52-DoH-Audit.ps1 -OutputFormat Json -OutputPath .\reports\doh.json -PassThru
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
Import-Module (Join-Path $script:LibPath 'Output.psm1')        -Force
Import-Module (Join-Path $script:LibPath 'Common.psm1') -Force -DisableNameChecking
Import-Module (Join-Path $script:LibPath 'Console.psm1')       -Force
Import-Module (Join-Path $script:LibPath 'Results.psm1')       -Force
Import-Module (Join-Path $script:LibPath 'Registry.psm1') -Force -DisableNameChecking
Import-Module (Join-Path $script:LibPath 'Serialization.psm1') -Force

Set-StrictMode -Version Latest
$script:__V2Context = Initialize-V2Context -ScriptName '52-DoH-Audit.ps1' -BoundParameters $PSBoundParameters `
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
  $result = Get-V2ResultObject -ScriptName '52-DoH-Audit.ps1' -Mode $Mode -Result $unsupportedResult -Findings @() `
    -Summary $summary -Metadata @{ UnsupportedHost = $true }
  Write-ResultObject -ResultObject $result -OutputFormat $OutputFormat -OutputPath $OutputPath
  if ($PassThru) { $result }
  exit (Get-V2ExitCode -Result $unsupportedResult)
}

# ----------------------------
# Constants
# ----------------------------

function Invoke-Capability52MainPhase01 {
  param([hashtable]$RunState)
  $script:DnsCacheParams = 'HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters'

  # Well-known DoH-capable resolvers (IP addresses as registered with Windows DoH template list)
  $script:KnownDohResolvers = @(
    '1.1.1.1',        # Cloudflare
    '1.0.0.1',        # Cloudflare secondary
    '2606:4700:4700::1111', # Cloudflare IPv6
    '2606:4700:4700::1001', # Cloudflare IPv6 secondary
    '8.8.8.8',        # Google
    '8.8.4.4',        # Google secondary
    '2001:4860:4860::8888', # Google IPv6
    '2001:4860:4860::8844', # Google IPv6 secondary
    '9.9.9.9',        # Quad9
    '149.112.112.112',# Quad9 secondary
    '2620:fe::fe',    # Quad9 IPv6
    '2620:fe::9',     # Quad9 IPv6 secondary
    '208.67.222.222', # OpenDNS
    '208.67.220.220'  # OpenDNS secondary
  )

  # EnableAutoDoh values:
  # 0 = DoH disabled
  # 1 = DoH enabled, use IETF DoH
  # 2 = DoH enabled automatically when resolver supports it
  $script:DoHModeMap = @{
    0 = 'Disabled'
    1 = 'Enabled (Explicit)'
    2 = 'Enabled (Automatic)'
  }

  # ----------------------------
  # Main
  # ----------------------------

  $script:Findings = Get-FindingsList

  $RunState.enableAutoDoh          = $null
  $RunState.dohModeLabel           = 'NotConfigured'
  $RunState.dohNameServers         = @()
  $RunState.dohBootstrapAddresses  = @()
  $RunState.unknownResolvers       = @()

  # 1. Read EnableAutoDoh. Windows ignores a value that is not a DWORD.
  $RunState.enableAutoDoh = Get-RegDwordOrNull -Path $script:DnsCacheParams -Name 'EnableAutoDoh'
}
function Set-DohPolicySource {
  # The policy wins over the EnableAutoDoh registry switch. Numbers: 1 prohibit, 2 allow, 3 require.
  param([hashtable]$RunState)
  $policy = Get-RegDwordOrNull -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' -Name 'DoHPolicy'
  $RunState.dohPolicy = $policy
  switch ($policy) {
    1 {
      $RunState.dohOverride = 'Prohibited by policy'
      Add-Finding -FindingList $script:Findings -Code 'DOH-PolicyProhibited' -Severity 'High' `
        -Message 'Group Policy prohibits DoH (DoHPolicy=1). All DNS queries use plaintext UDP/TCP.'
    }
    2 {
      $RunState.dohOverride = 'Allowed by policy'
      Add-Finding -FindingList $script:Findings -Code 'DOH-PolicyAllowed' -Severity 'Medium' `
        -Message 'Group Policy allows DoH but does not require it (DoHPolicy=2). Plaintext DNS fallback is permitted.'
    }
    3 {
      $RunState.dohOverride = 'Required by policy'
      Add-Finding -FindingList $script:Findings -Code 'DOH-PolicyRequired' -Severity 'Info' `
        -Message 'Group Policy requires DoH (DoHPolicy=3).'
    }
    default {
      if ($null -ne $policy) {
        Add-Finding -FindingList $script:Findings -Code 'DOH-PolicyUnknownValue' -Severity 'Medium' `
          -Message ("DoHPolicy has an unexpected value: {0}." -f $policy)
      }
    }
  }
}
function Get-DohServerState {
  # One entry per configured DNS server, with the DoH template that Windows uses for it, if any.
  param([bool]$Automatic)
  # fec0:0:0:ffff::1 to ::3 are placeholders of Windows for an interface without IPv6 DNS servers.
  $servers = @(Get-DnsClientServerAddress -ErrorAction Stop | ForEach-Object { $_.ServerAddresses } | Where-Object { $_ -and $_ -notlike 'fec0:0:0:ffff::*' } | Select-Object -Unique)
  $templates = @(Get-DnsClientDohServerAddress -ErrorAction Stop | Where-Object { $_.AutoUpgrade -or $Automatic })
  foreach ($server in $servers) {
    [pscustomobject]@{ Server = $server; Template = ($templates | Where-Object { $_.ServerAddress -eq $server } | Select-Object -First 1) }
  }
}
function Set-DohTemplateSource {
  # Without a policy, Windows uses DoH only for a configured server whose template upgrades automatically, or for
  # every server with a template when EnableAutoDoh is 2.
  param([hashtable]$RunState)
  if ($null -ne $RunState.dohPolicy -or $RunState.enableAutoDoh -notin $null, 2) { return }
  if (-not (Get-Command -Name Get-DnsClientDohServerAddress -ErrorAction SilentlyContinue)) {
    # EnableAutoDoh=2 needs the templates; without them nothing could be checked.
    $severity = if ($RunState.enableAutoDoh -eq 2) { 'Medium' } else { 'Info' }
    Add-Finding -FindingList $script:Findings -Code 'DOH-TemplatesUnavailable' -Severity $severity `
      -Message 'This Windows version has no DoH server templates (Get-DnsClientDohServerAddress).'
    return
  }
  try {
    $servers = @(Get-DohServerState -Automatic ($RunState.enableAutoDoh -eq 2))
  } catch {
    Add-Finding -FindingList $script:Findings -Code 'DOH-TemplateQueryFailed' -Severity 'Medium' `
      -Message ("DoH server templates could not be checked: {0}" -f $_.Exception.Message)
    return
  }
  Add-DohServerFinding -RunState $RunState -Servers $servers
}
function Add-DohServerFinding {
  param([hashtable]$RunState, [AllowEmptyCollection()][object[]]$Servers)
  $used = @($Servers | Where-Object { $_.Template })
  if ($used.Count -eq 0 -and $null -eq $RunState.enableAutoDoh) { return }
  foreach ($server in $used) { Add-DohTemplateFinding -Template $server.Template }
  foreach ($server in @($Servers | Where-Object { -not $_.Template })) {
    Add-Finding -FindingList $script:Findings -Code 'DOH-ServerPlaintext' -Severity 'Medium' `
      -Message ("DNS server '{0}' has no DoH template that Windows uses. Queries to it stay plaintext." -f $server.Server)
  }
  if ($null -eq $RunState.enableAutoDoh) { $RunState.dohOverride = 'Enabled (Server templates)' }
}
function Add-DohTemplateFinding {
  param($Template)
  Add-Finding -FindingList $script:Findings -Code 'DOH-AutoUpgrade' -Severity 'Info' `
    -Message ("DNS server '{0}' is upgraded to DoH automatically." -f $Template.ServerAddress)
  if ($Template.AllowFallbackToUdp) {
    Add-Finding -FindingList $script:Findings -Code 'DOH-FallbackAllowed' -Severity 'Medium' `
      -Message ("DNS server '{0}' allows fallback to plaintext DNS." -f $Template.ServerAddress)
  }
}
function Invoke-Capability52MainPhase02 {
  param([hashtable]$RunState)
  if ($RunState['dohOverride']) {
    $RunState.dohModeLabel = $RunState['dohOverride']
    return
  }
  if ($null -eq $RunState.enableAutoDoh) {
    $RunState.dohModeLabel = 'NotConfigured'
    Add-Finding -FindingList $script:Findings -Code 'DOH-NotConfigured' -Severity 'Medium' `
      -Message 'EnableAutoDoh is absent or not a DWORD. DoH is not explicitly configured; the DNS client may use plaintext DNS.'
  } else {
    $RunState.dohModeLabel = $script:DoHModeMap[[int]$RunState.enableAutoDoh]
    if (-not $RunState.dohModeLabel) { $RunState.dohModeLabel = "Unknown($($RunState.enableAutoDoh))" }

    switch ([int]$RunState.enableAutoDoh) {
      0 {
        Add-Finding -FindingList $script:Findings -Code 'DOH-Disabled' -Severity 'High' `
          -Message 'DoH is explicitly disabled (EnableAutoDoh=0). All DNS queries use plaintext UDP/TCP.'
      }
      1 {
        Add-Finding -FindingList $script:Findings -Code 'DOH-EnabledExplicit' -Severity 'Info' `
          -Message 'DoH is enabled with explicit server configuration (EnableAutoDoh=1).'
      }
      2 {
        Add-Finding -FindingList $script:Findings -Code 'DOH-EnabledAutomatic' -Severity 'Info' `
          -Message 'DoH is enabled automatically for supported resolvers (EnableAutoDoh=2).'
      }
      default {
        Add-Finding -FindingList $script:Findings -Code 'DOH-UnknownValue' -Severity 'Medium' `
          -Message ("EnableAutoDoh has an unexpected value: {0}." -f $RunState.enableAutoDoh)
      }
    }
  }
}
function Invoke-Capability52MainPhase03 {
  param([hashtable]$RunState)
  try {
    $rawServers = Get-RegValue -Path $script:DnsCacheParams -Name 'DohNameServers' -ErrorAction SilentlyContinue
    if ($null -ne $rawServers) {
      # Multi-string or space/newline-separated
      $RunState.dohNameServers = @($rawServers -split '[\r\n\s]+' | Where-Object { $_ -ne '' })

      foreach ($server in $RunState.dohNameServers) {
        if ($server -notin $script:KnownDohResolvers) {
          $RunState.unknownResolvers += $server
          Add-Finding -FindingList $script:Findings -Code 'DOH-UnknownResolver' -Severity 'Medium' `
            -Message ("DoH name server '{0}' is not in the list of known DoH-capable resolvers. Verify this is an authorized resolver." -f $server)
        } else {
          Add-Finding -FindingList $script:Findings -Code 'DOH-KnownResolver' -Severity 'Info' `
            -Message ("DoH name server '{0}' is a known DoH-capable resolver." -f $server)
        }
      }
    } else {
      if (-not $RunState['dohOverride'] -and [string]$RunState.enableAutoDoh -eq '1') {
        Add-Finding -FindingList $script:Findings -Code 'DOH-NoServersConfigured' -Severity 'High' `
          -Message 'DoH is set to explicit mode (EnableAutoDoh=1) but DohNameServers is not configured. DoH may not function.'
      }
    }
  } catch {
    Add-Finding -FindingList $script:Findings -Code 'DOH-ServerQueryFailed' -Severity 'Low' `
      -Message ("Could not query DohNameServers: {0}" -f $_.Exception.Message)
  }
}
function Invoke-Capability52MainPhase04 {
  param([hashtable]$RunState)
  try {
    $bootstrapRaw = Get-RegValue -Path $script:DnsCacheParams -Name 'ServerAddresses' -ErrorAction SilentlyContinue
    if ($null -ne $bootstrapRaw) {
      $RunState.dohBootstrapAddresses = @($bootstrapRaw -split '[\r\n\s]+' | Where-Object { $_ -ne '' })
    }
  } catch {
    Write-Verbose ("DoH bootstrap address query failed: {0}" -f $_.Exception.Message)
  }
}
function Invoke-Capability52MainPhase05 {
  param([hashtable]$RunState)
  try {
    $autoDohMode = if ($null -ne $RunState.enableAutoDoh) { [int]$RunState.enableAutoDoh } else { -1 }
    if ($autoDohMode -gt 0 -and $RunState.dohNameServers.Count -gt 0) {
      # DoH is configured; check whether fallback is restricted.
      $blockFallback = Get-RegDwordOrNull -Path $script:DnsCacheParams -Name 'BlockUntrustedDoh'
      if ($blockFallback -ne 1) {
        Add-Finding -FindingList $script:Findings -Code 'DOH-FallbackAllowed' -Severity 'Medium' `
          -Message 'DoH is configured but BlockUntrustedDoh is not set to 1. Plaintext DNS fallback may be permitted.'
      } else {
        Add-Finding -FindingList $script:Findings -Code 'DOH-FallbackBlocked' -Severity 'Info' `
          -Message 'BlockUntrustedDoh=1: plaintext DNS fallback is prohibited when DoH fails.'
      }
    }
  } catch {
    Write-Verbose ("DoH plaintext fallback query failed: {0}" -f $_.Exception.Message)
  }
}
function Invoke-Capability52MainPhase06 {
  param([hashtable]$RunState)
  if ($ConfigPath) {
    Add-Finding -FindingList $script:Findings -Code 'DOH-ConfigPathIgnored' -Severity 'Medium' `
      -Message 'This audit reads no configuration file; -ConfigPath was ignored.'
  }
  $Findings = @($script:Findings.ToArray())
  $findingsCount = @($Findings).Count

  $RunState.summary = [pscustomobject]@{
    ComputerName           = $env:COMPUTERNAME
    Timestamp              = Get-Date
    Mode                   = $Mode
    DoHMode                = $RunState.dohModeLabel
    EnableAutoDoh          = $RunState.enableAutoDoh
    ConfiguredServers      = $RunState.dohNameServers.Count
    UnknownResolvers       = $RunState.unknownResolvers.Count
    BootstrapAddresses     = $RunState.dohBootstrapAddresses.Count
    FindingsCount          = $findingsCount
  }

  if (-not $Quiet -and $OutputFormat -eq 'Console') {
    Write-Section -Title 'DNS-over-HTTPS (DoH) Audit'
    Write-KeyValue -Key 'DoHMode'           -Value $RunState.dohModeLabel
    Write-KeyValue -Key 'ConfiguredServers' -Value ([string]$RunState.dohNameServers.Count)
    Write-KeyValue -Key 'UnknownResolvers'  -Value ([string]$RunState.unknownResolvers.Count)
    Write-KeyValue -Key 'Findings'          -Value ([string]$findingsCount)
  }
}
function Invoke-Capability52Main {
  param()
  $RunState = @{

  }
  . Invoke-Capability52MainPhase01 -RunState $RunState
  Set-DohPolicySource -RunState $RunState
  Set-DohTemplateSource -RunState $RunState
  . Invoke-Capability52MainPhase02 -RunState $RunState
  . Invoke-Capability52MainPhase03 -RunState $RunState
  . Invoke-Capability52MainPhase04 -RunState $RunState
  . Invoke-Capability52MainPhase05 -RunState $RunState
  . Invoke-Capability52MainPhase06 -RunState $RunState
  $script:RunState = $RunState
}

. Invoke-Capability52Main
$resultToken = Get-OpenFindingResultToken -Findings $Findings -Strict:$Strict -Failed:([bool]($Findings | Where-Object { $_.Severity -eq 'High' }))
$v2Result = Get-V2ResultObject -ScriptName '52-DoH-Audit.ps1' -Mode $Mode `
  -Result $resultToken -Findings $Findings -Summary $RunState.summary `
  -Metadata @{ UnknownResolvers = $RunState.unknownResolvers; DohNameServers = $RunState.dohNameServers }

Write-ResultObject -ResultObject $v2Result -OutputFormat $OutputFormat -OutputPath $OutputPath
if ($PassThru) { $v2Result }
exit (Get-V2ExitCode -Result $resultToken)
