#requires -version 5.1
<#
.SYNOPSIS
Audit Windows Defender Application Guard readiness.

.DESCRIPTION
Checks whether the prerequisites for Windows Defender Application Guard (WDAG)
are met on the current system:
- Hyper-V feature installed (Microsoft-Hyper-V-All).
- WDAG feature installed (Windows-Defender-ApplicationGuard).
- WDAG policy settings via registry (HKLM:\SOFTWARE\Policies\Microsoft\AppHVSI).
- Hardware virtualization support indicators.

Findings:
- INFO if required features are not available on this OS edition.
- WARN if features are available but not enabled.
- WARN if WDAG policies are not configured.
- WARN if a feature, the policy, or virtualization support could not be queried.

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
When -PassThru is used, emits a PSCustomObject v2 result with ScriptName, Mode, Result, Findings, Summary, and Metadata properties.

.EXAMPLE
.\47-WDAG-Readiness-Audit.ps1

.EXAMPLE
.\47-WDAG-Readiness-Audit.ps1 -OutputFormat Json -OutputPath C:\Temp\wdag.json -PassThru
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
Import-Module (Join-Path $script:LibPath 'Output.psm1') -Force
Import-Module (Join-Path $script:LibPath 'Common.psm1') -Force -DisableNameChecking
Import-Module (Join-Path $script:LibPath 'Console.psm1') -Force
Import-Module (Join-Path $script:LibPath 'Results.psm1') -Force
Import-Module (Join-Path $script:LibPath 'Serialization.psm1') -Force
Import-Module (Join-Path $script:LibPath 'Registry.psm1') -Force -DisableNameChecking

Set-StrictMode -Version Latest
$script:__V2Context = Initialize-V2Context -ScriptName '47-WDAG-Readiness-Audit.ps1' -BoundParameters $PSBoundParameters `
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
  $result = Get-V2ResultObject -ScriptName '47-WDAG-Readiness-Audit.ps1' -Mode $Mode -Result $unsupportedResult -Findings @() -Summary $summary -Metadata @{ UnsupportedHost = $true }
  Write-ResultObject -ResultObject $result -OutputFormat $OutputFormat -OutputPath $OutputPath
  if ($PassThru) { $result }
  exit (Get-V2ExitCode -Result $unsupportedResult)
}

# ----------------------------
# Main
# ----------------------------

function Get-WdagFeature {
  # Code is the finding prefix. A feature the edition does not have is information, a failed query is open.
  param([string]$FeatureName, [string]$Label, [string]$Code)
  $result = [pscustomobject]@{ Available = $false; Missing = $false; State = $null }
  $feature = $null
  try {
    $feature = Get-WindowsOptionalFeature -Online -FeatureName $FeatureName -ErrorAction Stop
  } catch {
    # 0x800f080c: the feature name is unknown to this Windows image.
    if ($_.Exception.HResult -ne 0x800f080c) {
      Add-Finding -FindingList $script:Findings -Code "${Code}QueryFailed" -Severity 'Medium' `
        -Message ("{0} feature could not be checked: {1}" -f $Label, $_.Exception.Message)
      return $result
    }
  }
  if ($null -eq $feature) {
    $result.Missing = $true
    Add-Finding -FindingList $script:Findings -Code "${Code}NotAvailable" -Severity 'Info' `
      -Message ("{0} feature does not exist on this Windows edition." -f $Label)
    return $result
  }
  $result.Available = $true
  $result.State = $feature.State
  if ($feature.State -ne 'Enabled') {
    Add-Finding -FindingList $script:Findings -Code "${Code}NotEnabled" -Severity 'Medium' `
      -Message ("{0} feature is available but not enabled (State={1})." -f $Label, $feature.State)
  } else {
    Add-Finding -FindingList $script:Findings -Code "${Code}Enabled" -Severity 'Info' `
      -Message ("{0} feature is enabled." -f $Label)
  }
  return $result
}

function Get-WdagVirtualization {
  # Returns $null when the state could not be read.
  try {
    $cpu = Get-CimInstance -ClassName Win32_Processor -ErrorAction Stop | Select-Object -First 1
    if (-not $cpu) { throw 'Win32_Processor returned nothing.' }
    $enabled = [bool]$cpu.VirtualizationFirmwareEnabled
    # Windows reports the firmware flag as false while a hypervisor is running.
    if (-not $enabled) {
      $system = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
      $enabled = [bool](Get-OptionalProperty -Object $system -Name 'HypervisorPresent' -Default $false)
    }
  } catch {
    Add-Finding -FindingList $script:Findings -Code 'WDAG-VirtQueryFailed' -Severity 'Medium' `
      -Message ("Could not query virtualization support: {0}" -f $_.Exception.Message)
    return $null
  }
  if ($enabled) {
    Add-Finding -FindingList $script:Findings -Code 'WDAG-VirtEnabled' -Severity 'Info' `
      -Message 'Hardware virtualization is enabled.'
  } else {
    Add-Finding -FindingList $script:Findings -Code 'WDAG-VirtDisabled' -Severity 'Medium' `
      -Message 'Hardware virtualization is not enabled in firmware and no hypervisor is running.'
  }
  return $enabled
}

function Invoke-Capability47MainPhase01 {
  param([hashtable]$RunState)
  $script:Findings = Get-FindingsList
  if ($ConfigPath) {
    Add-Finding -FindingList $script:Findings -Code 'WDAG-ConfigPathIgnored' -Severity 'Medium' `
      -Message 'This audit reads no configuration file; -ConfigPath was ignored.'
  }

  # 1. Hyper-V and WDAG features
  $RunState.hyperV = Get-WdagFeature -FeatureName 'Microsoft-Hyper-V-All' -Label 'Hyper-V' -Code 'WDAG-HyperV'
  $RunState.wdag = Get-WdagFeature -FeatureName 'Windows-Defender-ApplicationGuard' `
    -Label 'Windows Defender Application Guard' -Code 'WDAG-Feature'

  # 2. Check WDAG policy settings
  $RunState.wdagPolicyPath = 'HKLM:\SOFTWARE\Policies\Microsoft\AppHVSI'
  $RunState.wdagPolicies   = @{}
}
function Invoke-Capability47MainPhase02 {
  param([hashtable]$RunState)
  try {
    if (Test-Path -LiteralPath $RunState.wdagPolicyPath) {
      $policyProps = Get-ItemProperty -LiteralPath $RunState.wdagPolicyPath -ErrorAction Stop
      foreach ($prop in $policyProps.PSObject.Properties) {
        if ($prop.Name -notmatch '^PS') {
          $RunState.wdagPolicies[$prop.Name] = $prop.Value
        }
      }

      if ($RunState.wdagPolicies.Count -eq 0) {
        Add-Finding -FindingList $script:Findings -Code 'WDAG-PolicyEmpty' -Severity 'Medium' `
          -Message 'WDAG policy registry key exists but contains no configured values.'
      } else {
        Add-Finding -FindingList $script:Findings -Code 'WDAG-PolicyConfigured' -Severity 'Info' `
          -Message ("WDAG policy key has {0} configured value(s)." -f $RunState.wdagPolicies.Count)
      }
    } else {
      # Without the feature, a policy would do nothing.
      $severity = if ($RunState.wdag.Missing) { 'Info' } else { 'Medium' }
      Add-Finding -FindingList $script:Findings -Code 'WDAG-PolicyMissing' -Severity $severity `
        -Message 'WDAG policy registry key (AppHVSI) not found. WDAG policies are not configured via GPO/MDM.'
    }
  } catch {
    Add-Finding -FindingList $script:Findings -Code 'WDAG-PolicyReadFailed' -Severity 'Medium' `
      -Message ("Failed to read WDAG policy registry: {0}" -f $_.Exception.Message)
  }
}
function Invoke-Capability47MainPhase03 {
  param([hashtable]$RunState)
  $RunState.virtualizationOk = Get-WdagVirtualization

  # ----------------------------
  # Build summary & result
  # ----------------------------

  $Findings      = @($script:Findings.ToArray())
  $findingsCount = @($Findings).Count

  $RunState.summary = [pscustomobject]@{
    ComputerName          = $env:COMPUTERNAME
    Timestamp             = Get-Date
    HyperVAvailable       = $RunState.hyperV.Available
    HyperVState           = $RunState.hyperV.State
    WDAGAvailable         = $RunState.wdag.Available
    WDAGState             = $RunState.wdag.State
    WDAGPolicyConfigured  = ($RunState.wdagPolicies.Count -gt 0)
    VirtualizationEnabled = $RunState.virtualizationOk
    FindingsCount         = $findingsCount
  }

  if (-not $Quiet -and $OutputFormat -eq 'Console') {
    Write-Section -Title 'WDAG Readiness Audit'
    Write-KeyValue -Key 'HyperV'          -Value ([string]$RunState.hyperV.State)
    Write-KeyValue -Key 'WDAG'            -Value ([string]$RunState.wdag.State)
    Write-KeyValue -Key 'Virtualization'  -Value ([string]$RunState.virtualizationOk)
    Write-KeyValue -Key 'Findings'        -Value ([string]$findingsCount)
  }
}
function Invoke-Capability47Main {
  param()
  $RunState = @{

  }
  . Invoke-Capability47MainPhase01 -RunState $RunState
  . Invoke-Capability47MainPhase02 -RunState $RunState
  . Invoke-Capability47MainPhase03 -RunState $RunState
  $script:RunState = $RunState
}

. Invoke-Capability47Main

$resultToken = Get-OpenFindingResultToken -Findings $Findings -Strict:$Strict -Failed:([bool]($Findings | Where-Object { $_.Severity -eq 'High' }))
$v2Result = Get-V2ResultObject -ScriptName '47-WDAG-Readiness-Audit.ps1' -Mode $Mode `
  -Result $resultToken -Findings $Findings -Summary $RunState.summary `
  -Metadata @{ WDAGPolicies = $RunState.wdagPolicies }

Write-ResultObject -ResultObject $v2Result -OutputFormat $OutputFormat -OutputPath $OutputPath
if ($PassThru) { $v2Result }
exit (Get-V2ExitCode -Result $resultToken)
