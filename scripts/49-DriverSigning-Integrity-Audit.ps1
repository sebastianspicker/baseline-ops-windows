#requires -version 5.1
<#
.SYNOPSIS
Audit driver signing enforcement and kernel code integrity.

.DESCRIPTION
Checks driver signing and code integrity settings:
- TESTSIGNING flag via bcdedit (expected to be off on hardened systems).
- NOINTEGRITYCHECKS flag via bcdedit (should be OFF).
- Memory integrity (Core Isolation / HVCI) via registry
  HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity.
- HVCI running status (connects to script 13).

Findings:
- HIGH if TESTSIGNING is enabled (allows unsigned drivers).
- HIGH if NOINTEGRITYCHECKS is enabled (disables driver signature verification).
- WARN if HVCI / Memory Integrity is not enabled or not running.
- WARN if bcdedit or the DeviceGuard status could not be queried.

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
.\49-DriverSigning-Integrity-Audit.ps1

.EXAMPLE
.\49-DriverSigning-Integrity-Audit.ps1 -OutputFormat Json -OutputPath C:\Temp\driver-signing.json -PassThru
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
Import-Module (Join-Path $script:LibPath 'External.psm1') -Force -DisableNameChecking

Set-StrictMode -Version Latest
$script:__V2Context = Initialize-V2Context -ScriptName '49-DriverSigning-Integrity-Audit.ps1' -BoundParameters $PSBoundParameters `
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
  $result = Get-V2ResultObject -ScriptName '49-DriverSigning-Integrity-Audit.ps1' -Mode $Mode -Result $unsupportedResult -Findings @() -Summary $summary -Metadata @{ UnsupportedHost = $true }
  Write-ResultObject -ResultObject $result -OutputFormat $OutputFormat -OutputPath $OutputPath
  if ($PassThru) { $result }
  exit (Get-V2ExitCode -Result $unsupportedResult)
}

# ----------------------------
# Main
# ----------------------------

function Invoke-Capability49MainPhase01 {
  param([hashtable]$RunState)
  $script:Findings = Get-FindingsList
  if ($ConfigPath) {
    Add-Finding -FindingList $script:Findings -Code 'DS-ConfigPathIgnored' -Severity 'Medium' `
      -Message 'This audit reads no configuration file; -ConfigPath was ignored.'
  }

  $RunState.testSigning       = $null
  $RunState.noIntegrityChecks = $null
  $RunState.hvciEnabled       = $null
  $RunState.hvciRunning       = $null
  $RunState.bcdeditRaw        = $null
}
function Add-BcdFlagFinding {
  # Returns Yes or No; $null when bcdedit shows a value in another language.
  param([string]$BcdOutput, [hashtable]$Flag)

  $match = [regex]::Match($BcdOutput, "(?mi)^\s*$($Flag.Element)\s+(\S+)\s*$")
  if (-not $match.Success) {
    Add-Finding -FindingList $script:Findings -Code $Flag.DefaultCode -Severity 'Info' `
      -Message ("{0} not explicitly set in BCD (defaults to No)." -f $Flag.Element.ToUpperInvariant())
    return 'No'
  }
  switch ($match.Groups[1].Value) {
    'Yes' {
      Add-Finding -FindingList $script:Findings -Code $Flag.OnCode -Severity 'High' -Message $Flag.OnMessage
      return 'Yes'
    }
    'No' {
      Add-Finding -FindingList $script:Findings -Code $Flag.OffCode -Severity 'Info' `
        -Message ("{0} is disabled (expected baseline)." -f $Flag.Element.ToUpperInvariant())
      return 'No'
    }
  }
  Add-Finding -FindingList $script:Findings -Code 'DS-BcdValueUnreadable' -Severity 'Medium' `
    -Message ("{0} is set in BCD to '{1}', which is neither Yes nor No; check it manually." -f $Flag.Element.ToUpperInvariant(), $match.Groups[1].Value)
  return $null
}

function Get-BcdCurrentEntry {
  $bcdedit = Invoke-NativeCommand -Command 'bcdedit.exe' -Arguments @('/enum','{current}') -CaptureOutput -Quiet -TimeoutSeconds 30 -MaxOutputBytes 262144
  if ($null -eq $bcdedit -or -not $bcdedit.Success -or $bcdedit.TimedOut -or $bcdedit.OutputTruncated -or $bcdedit.StderrTruncated) { throw 'bcdedit query timed out, failed, or produced truncated output.' }
  $text = ([string]$bcdedit.Stdout).Trim()
  if (-not $text) { throw 'bcdedit returned no output.' }
  return $text
}

function Invoke-Capability49MainPhase02 {
  param([hashtable]$RunState)
  try {
    $RunState.bcdeditRaw = Get-BcdCurrentEntry
  } catch {
    Add-Finding -FindingList $script:Findings -Code 'DS-BcdeditFailed' -Severity 'Medium' `
      -Message ("bcdedit query failed (may require elevation): {0}" -f $_.Exception.Message)
    return
  }
  $RunState.testSigning = Add-BcdFlagFinding -BcdOutput $RunState.bcdeditRaw -Flag @{
    Element = 'testsigning'; OnCode = 'DS-TestSigningEnabled'; OffCode = 'DS-TestSigningOff'; DefaultCode = 'DS-TestSigningDefault'
    OnMessage = 'TESTSIGNING is enabled. Unsigned or test-signed drivers can load, which conflicts with a hardened driver-signing baseline.'
  }
  $RunState.noIntegrityChecks = Add-BcdFlagFinding -BcdOutput $RunState.bcdeditRaw -Flag @{
    Element = 'nointegritychecks'; OnCode = 'DS-NoIntegrityChecks'; OffCode = 'DS-IntegrityChecksOn'; DefaultCode = 'DS-IntegrityChecksDefault'
    OnMessage = 'NOINTEGRITYCHECKS is enabled. Driver signature verification is disabled. Critical security risk.'
  }
}
function Invoke-Capability49MainPhase03 {
  param([hashtable]$RunState)
  $hvciRegPath = 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity'
  # Windows ignores a value of another type, so only a DWORD counts.
  $hvciValue = Get-RegDwordOrNull -Path $hvciRegPath -Name 'Enabled'
  if ($null -eq $hvciValue) {
    # Group Policy can switch it on without this value.
    $severity = if ($RunState.hvciRunning) { 'Info' } else { 'Medium' }
    Add-Finding -FindingList $script:Findings -Code 'DS-HVCINotConfigured' -Severity $severity `
      -Message 'HVCI Enabled value is not set as a DWORD or could not be read. Memory integrity may not be configured.'
    return
  }
  $RunState.hvciEnabled = ($hvciValue -eq 1)
  if ($RunState.hvciEnabled) {
    Add-Finding -FindingList $script:Findings -Code 'DS-HVCIEnabled' -Severity 'Info' `
      -Message 'Memory integrity (HVCI) is enabled via registry.'
  } else {
    Add-Finding -FindingList $script:Findings -Code 'DS-HVCIDisabled' -Severity 'Medium' `
      -Message ("Memory integrity (HVCI) is not enabled (Enabled={0})." -f $hvciValue)
  }
}
function Invoke-Capability49MainPhase04 {
  param([hashtable]$RunState)
  try {
    $dgStatus = Get-CimInstance -ClassName Win32_DeviceGuard -Namespace 'root\Microsoft\Windows\DeviceGuard' -ErrorAction Stop
    if ($null -eq $dgStatus) { throw 'Win32_DeviceGuard returned nothing.' }
    # SecurityServicesRunning: 1 = Credential Guard, 2 = HVCI
    $RunState.hvciRunning = (@($dgStatus.SecurityServicesRunning) -contains 2)
    if ($RunState.hvciRunning) {
      Add-Finding -FindingList $script:Findings -Code 'DS-HVCIRunning' -Severity 'Info' `
        -Message 'HVCI is actively running (confirmed via DeviceGuard WMI).'
    } else {
      Add-Finding -FindingList $script:Findings -Code 'DS-HVCINotRunning' -Severity 'Medium' `
        -Message 'HVCI is not in the running security services list.'
    }
  } catch {
    Add-Finding -FindingList $script:Findings -Code 'DS-DeviceGuardQueryFailed' -Severity 'Medium' `
      -Message ("DeviceGuard WMI query failed; whether HVCI runs is unknown: {0}" -f $_.Exception.Message)
  }
}
function Invoke-Capability49MainPhase05 {
  param([hashtable]$RunState)
  # ----------------------------
  # Build summary & result
  # ----------------------------

  $Findings      = @($script:Findings.ToArray())
  $findingsCount = @($Findings).Count

  $RunState.summary = [pscustomobject]@{
    ComputerName       = $env:COMPUTERNAME
    Timestamp          = Get-Date
    TestSigning        = $RunState.testSigning
    NoIntegrityChecks  = $RunState.noIntegrityChecks
    HVCIEnabled        = $RunState.hvciEnabled
    HVCIRunning        = $RunState.hvciRunning
    FindingsCount      = $findingsCount
  }

  if (-not $Quiet -and $OutputFormat -eq 'Console') {
    Write-Section -Title 'Driver Signing / Integrity Audit'
    Write-KeyValue -Key 'TestSigning'       -Value ([string]$RunState.testSigning)
    Write-KeyValue -Key 'NoIntegrityChecks' -Value ([string]$RunState.noIntegrityChecks)
    Write-KeyValue -Key 'HVCI Enabled'      -Value ([string]$RunState.hvciEnabled)
    Write-KeyValue -Key 'HVCI Running'      -Value ([string]$RunState.hvciRunning)
    Write-KeyValue -Key 'Findings'          -Value ([string]$findingsCount)
  }
}
function Invoke-Capability49Main {
  param()
  $RunState = @{

  }
  . Invoke-Capability49MainPhase01 -RunState $RunState
  . Invoke-Capability49MainPhase02 -RunState $RunState
  . Invoke-Capability49MainPhase04 -RunState $RunState
  . Invoke-Capability49MainPhase03 -RunState $RunState
  . Invoke-Capability49MainPhase05 -RunState $RunState
  $script:RunState = $RunState
}

. Invoke-Capability49Main

$resultToken = Get-OpenFindingResultToken -Findings $Findings -Strict:$Strict -Failed:([bool]($Findings | Where-Object { $_.Severity -eq 'High' }))
$v2Result = Get-V2ResultObject -ScriptName '49-DriverSigning-Integrity-Audit.ps1' -Mode $Mode `
  -Result $resultToken -Findings $Findings -Summary $RunState.summary `
  -Metadata @{ BcdeditRaw = $RunState.bcdeditRaw }

Write-ResultObject -ResultObject $v2Result -OutputFormat $OutputFormat -OutputPath $OutputPath
if ($PassThru) { $v2Result }
exit (Get-V2ExitCode -Result $resultToken)
