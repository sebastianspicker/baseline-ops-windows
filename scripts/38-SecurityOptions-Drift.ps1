#Requires -RunAsAdministrator
#requires -version 5.1
<#
.SYNOPSIS
Audit/drift sensor for selected "Security Options"-adjacent settings via registry indicators.

.DESCRIPTION
- Always runs built-in baseline checks (LmCompatibilityLevel, EnableLUA).
- Optionally loads desired state from JSON (path or inline JSON), compares, and can remediate drift.
- A value of another registry type than the desired one is drift. A value that cannot be read is reported and never written.
- Every write is confirmed on its own and read back; the old values are written next to -ExportPath or -OutputPath as
  *.previous-values-<time>.json before the first change and are part of the result.
- Remediate writes only to an allowlist of HKLM Security Options keys and never to values that load code (see DesiredJson); anything else is reported, never written.
- A DesiredJson that is given but missing, unreadable, invalid or holds a malformed entry ends the run with FAIL; nothing
  is written. Without DesiredJson only the baseline checks run.
- Pipeline output: exactly one structured object (safe for Export-Csv / ConvertTo-Json / Where-Object).
- Console output: formatted, colorized summary via Write-UiLine / Write-Information only.

.PARAMETER Mode
Audit | Remediate

.PARAMETER DesiredJson
Either:
1) Path to a JSON file supplied with $DesiredJson, or
2) Inline JSON string.
Audit compares any path. Remediate writes only to these exact HKLM keys (no subkeys): Control\Lsa, Lsa\MSV1_0,
Lsa\FipsAlgorithmPolicy, Lsa\pku2u, Policies\System, Policies\System\Kerberos\Parameters, LanmanServer\Parameters,
LanmanWorkstation\Parameters, Netlogon\Parameters, Services\LDAP, Winlogon, Session Manager, Session Manager\Kernel,
Session Manager\Memory Management, and Print\Providers\LanMan Print Services\Servers. Values that name code to run
(for example ServiceDll, Userinit, Shell, BootExecute, the Lsa package lists, MSV1_0 AuthN) are never written.
Any other path stays an open SECOPT-Drift finding plus SECOPT-PathNotAllowed (High) and the result is FAIL; nothing is written.

.PARAMETER ExportPath
Optional base path for CSV export (suffixes will be appended).

.PARAMETER Quiet
Suppress console output (still returns structured object).

.PARAMETER NoColor
Disable colorized console output.


.PARAMETER ConfigPath
  The same file as DesiredJson when that is not given. Two different values are refused.

.PARAMETER OutputFormat
  Output format: Console, Json, Csv, or None.

.PARAMETER OutputPath
  File path for Json/Csv output.

.PARAMETER PassThru
  Emit structured v2 result object to pipeline.

.PARAMETER Strict
  Treat warnings as failures.

.OUTPUTS
PSCustomObject with Summary, Findings, CurrentValues, Drift, DesiredLoaded.
.EXAMPLE
  .\38-SecurityOptions-Drift.ps1

#>


[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
  [ValidateSet('Audit','Remediate')]
  [string]$Mode = 'Audit',

  [string]$DesiredJson,

  [string]$ExportPath,

  [switch]$Quiet,

  [switch]$NoColor

,
  [string]$ConfigPath,
  [ValidateSet('Console','Json','Csv','None')][string]$OutputFormat = 'Console',
  [string]$OutputPath,
  [switch]$PassThru,
  [switch]$Strict
)

. (Join-Path $PSScriptRoot '_lib/Bootstrap.ps1')
function Initialize-Capability38Runtime {
  param($EntryBoundParameters)
  $RunState = @{

  }
Import-Module (Join-Path $script:LibPath 'Common.psm1') -Force -DisableNameChecking
Import-Module (Join-Path $script:LibPath 'Output.psm1') -Force
Import-Module (Join-Path $script:LibPath 'Console.psm1') -Force
Import-Module (Join-Path $script:LibPath 'Results.psm1') -Force
Import-Module (Join-Path $script:LibPath 'Validation.psm1') -Force
Import-Module (Join-Path $script:LibPath Serialization.psm1) -Force


Set-StrictMode -Version Latest
$script:__V2Context = Initialize-V2Context -ScriptName '38-SecurityOptions-Drift.ps1' -BoundParameters $EntryBoundParameters `
  -Values @{ Mode = $Mode; ConfigPath = $ConfigPath; OutputFormat = $OutputFormat; OutputPath = $OutputPath; PassThru = $PassThru; Strict = $Strict; Quiet = $Quiet; NoColor = $NoColor; DeriveRemediate = $false }
if ($script:__V2Context.Quiet) { $InformationPreference = 'SilentlyContinue'; $VerbosePreference = 'SilentlyContinue' }
$script:NoColor = [bool]$script:__V2Context.NoColor
$ErrorActionPreference = 'Stop'

$RunState.isWindowsHost = ($env:OS -eq 'Windows_NT')
  $script:RunState = $RunState
}

. Initialize-Capability38Runtime -EntryBoundParameters $PSBoundParameters
if (-not $RunState.isWindowsHost) {
  $summary = [pscustomobject]@{
    ComputerName = $env:COMPUTERNAME
    Timestamp    = Get-Date
    Mode         = $Mode
    Supported    = $false
    Notes        = @('Skipped: this script is only supported on Windows hosts.')
  }
  $unsupportedResult = if ($Strict) { 'FAIL' } else { 'WARN' }
  $result = Get-V2ResultObject -ScriptName '38-SecurityOptions-Drift.ps1' -Mode $Mode -Result $unsupportedResult -Findings @() -Summary $summary -Metadata @{ UnsupportedHost = $true }
  Write-ResultObject -ResultObject $result -OutputFormat $OutputFormat -OutputPath $OutputPath
  if ($PassThru) { $result }
  exit (Get-V2ExitCode -Result $unsupportedResult)
}

. (Join-Path $PSScriptRoot 'internal/38-SecurityOptions-Drift.baseline.ps1')

# -------------------------
# Script-scope state (avoid null method calls under StrictMode)
# -------------------------
function Initialize-SecurityOptionsCollections {
  param()
$script:Quiet         = [bool]$Quiet
$script:NoColor       = [bool]$NoColor
$script:Findings      = Get-FindingsList
$script:CurrentValues = New-Object System.Collections.Generic.List[object]
$script:Drift         = New-Object System.Collections.Generic.List[object]
$script:Previous      = New-Object System.Collections.Generic.List[object]
$script:PreviousStamp = Get-Date -Format 'yyyyMMdd-HHmmss'
}
. Initialize-SecurityOptionsCollections

# -------------------------
# Console helpers (Get-SeverityColor from lib/Console.psm1; Write-ConsoleSummary)
# -------------------------

function Format-Value {
  param([object]$Value)

  if ($null -eq $Value) { return '<null>' }
  if ($Value -is [byte[]]) { return ('0x' + (($Value | ForEach-Object { $_.ToString('X2') }) -join '')) }
  if ($Value -is [string[]]) { return ('[' + ($Value -join ',') + ']') }
  return ($Value.ToString())
}

# -------------------------
# Core helpers
# -------------------------

# $null when the key or the value does not exist; throws when the registry refuses the read.
function Get-Reg {
  param(
    [Parameter(Mandatory)][string]$Path,
    [Parameter(Mandatory)][string]$Name
  )

  try { $item = Get-Item -LiteralPath $Path -ErrorAction Stop }
  catch {
    if ([string]$_.CategoryInfo.Category -eq 'ObjectNotFound') { return $null }
    throw
  }
  if (@($item.GetValueNames()) -notcontains $Name) { return $null }
  # With variables as they are stored: that is what is compared, written and kept as the old value.
  return , $item.GetValue($Name, $null, 'DoNotExpandEnvironmentNames')
}

function Get-RegKind {
  param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$Name)
  try { return [string](Get-Item -LiteralPath $Path -ErrorAction Stop).GetValueKind($Name) }
  catch { return $null }
}

function Ensure-RegKey {
  param([Parameter(Mandatory)][string]$Path)

  if (-not (Test-Path -LiteralPath $Path)) {
    New-Item -Path $Path -Force | Out-Null
  }
}

function Normalize-RegistryType {
  param([Parameter(Mandatory)][string]$TypeRaw)

  $types = @{ dword = 'DWord'; qword = 'QWord'; string = 'String'; expandstring = 'ExpandString'; multistring = 'MultiString'; binary = 'Binary'; unknown = 'Unknown' }
  $key = $TypeRaw.Trim().ToLowerInvariant()
  if ($types.ContainsKey($key)) { return $types[$key] }
  return $null
}
function ConvertFrom-HexBytes {
  param([Parameter(Mandatory)][AllowEmptyString()][AllowEmptyCollection()][object]$Value)
  if ($Value -is [byte[]]) { return , $Value }
  $text = (([string]$Value) -replace '^0x','') -replace '[-\s]',''
  if ($text.Length -eq 0) { return , [byte[]]@() }
  if (($text.Length % 2) -ne 0) { throw "Binary value has odd hex length: '$Value'." }
  $bytes = New-Object byte[] ($text.Length / 2)
  for ($index = 0; $index -lt $bytes.Length; $index++) { $bytes[$index] = [Convert]::ToByte($text.Substring($index * 2, 2), 16) }
  return , $bytes
}

# [int]'' and [int]$false are 0, so an empty or wrong value would turn into the weakest setting.
function ConvertTo-RegistryNumber {
  param([Parameter(Mandatory)][AllowEmptyString()][AllowEmptyCollection()][object]$Value, [switch]$Long)

  $isWhole = $Value -is [int] -or $Value -is [long] -or ($Value -is [string] -and $Value -match '^\s*(-?\d+|0x[0-9a-fA-F]+)\s*$')
  if (-not $isWhole) { throw "'$Value' is not a whole number." }
  if ($Long) { return [long]$Value }
  return [int]$Value
}

function Normalize-ValueForType {
  param(
    [Parameter(Mandatory)][string]$Type,
    [Parameter(Mandatory)][AllowEmptyString()][AllowEmptyCollection()][object]$Value
  )

  switch ($Type) {
    'DWord' { return (ConvertTo-RegistryNumber -Value $Value) }
    'QWord' { return (ConvertTo-RegistryNumber -Value $Value -Long) }
    'MultiString' {
      if ($Value -is [System.Array]) { return , [string[]]$Value }
      return , [string[]]@([string]$Value)
    }
    'Binary' {
      return , (ConvertFrom-HexBytes -Value $Value)
    }
    default { return $Value }
  }
}

function Convert-ToDesiredObjectSafe {
  param([string]$InputValue)

  if ([string]::IsNullOrWhiteSpace($InputValue)) { return $null }

  try {
    $text = $InputValue
    if (-not $InputValue.TrimStart().StartsWith('{')) {
      $file = Sanitize-Path -Path $InputValue -MustExist
      if (-not $file) { throw 'The file was not found (inline JSON must start with "{").' }
      $text = Get-BoundedUtf8FileContent -Path $file -MaximumBytes 1048576
    }
    $desired = $text | ConvertFrom-Json
    if ($desired -isnot [System.Management.Automation.PSCustomObject] -or @($desired.PSObject.Properties).Count -eq 0) {
      throw 'The top level must be a JSON object that names registry paths.'
    }
    return $desired
  } catch {
    Add-Finding -FindingList $script:Findings -Code 'SECOPT-DesiredLoadFailed' -Severity 'High' -Message ("Desired JSON could not be loaded; nothing was compared or changed. Error: {0}" -f $_.Exception.Message) -TimestampLocal
    return $null
  }
}

# -DesiredJson, else -ConfigPath. Two different values are a conflict.
function Resolve-SecurityOptionsDesiredSource {
  param([string]$Desired, [string]$Config)
  if ([string]::IsNullOrWhiteSpace($Desired)) { return $Config }
  if (-not [string]::IsNullOrWhiteSpace($Config) -and $Config -ne $Desired) {
    Add-Finding -FindingList $script:Findings -Code 'SECOPT-ConfigConflict' -Severity 'High' -Message 'DesiredJson and ConfigPath name different desired states; nothing was compared or changed.' -TimestampLocal
    return $null
  }
  return $Desired
}

# Input that cannot be used blocks every write and fails the run.
function Test-SecurityOptionsUnusable {
  $codes = 'SECOPT-DesiredLoadFailed', 'SECOPT-ConfigConflict', 'SECOPT-DesiredMalformed', 'SECOPT-DesiredBadType', 'SECOPT-DesiredValueInvalid'
  return [bool](@($script:Findings | Where-Object { $codes -contains $_.Code }).Count)
}

function Set-Reg {
  [CmdletBinding(SupportsShouldProcess = $true)]
  param(
    [Parameter(Mandatory)][string]$Path,
    [Parameter(Mandatory)][string]$Name,
    [Parameter(Mandatory)]
    [ValidateSet('String','ExpandString','MultiString','Binary','DWord','QWord','Unknown')]
    [string]$Type,
    [Parameter(Mandatory)][AllowEmptyString()][AllowEmptyCollection()][object]$Value
  )

  Ensure-RegKey -Path $Path
  New-ItemProperty -LiteralPath $Path -Name $Name -PropertyType $Type -Value $Value -Force | Out-Null
}

function Compare-OrderedArray {
  param([object[]]$Current, [object[]]$Desired)
  if ($Current.Length -ne $Desired.Length) { return $false }
  for ($index = 0; $index -lt $Current.Length; $index++) {
    if ($Current[$index] -ne $Desired[$index]) { return $false }
  }
  return $true
}
function Compare-Value {
  param(
    [Parameter(Mandatory)][string]$Type,
    [Parameter(Mandatory)][AllowNull()][AllowEmptyString()][AllowEmptyCollection()][object]$Current,
    [Parameter(Mandatory)][AllowNull()][AllowEmptyString()][AllowEmptyCollection()][object]$Desired
  )

  if ($Type -eq 'Binary') {
    if ($null -eq $Current) { return $false }
    return (Compare-OrderedArray -Current @([byte[]]$Current) -Desired @([byte[]]$Desired))
  }

  if ($Type -eq 'MultiString') {
    if ($null -eq $Current) { return $false }
    return (Compare-OrderedArray -Current @([string[]]$Current) -Desired @([string[]]$Desired))
  }

  return ($Current -eq $Desired)
}

# -------------------------
# Preconditions
# -------------------------

function Invoke-Capability38MainPhase01 {
  param([hashtable]$RunState)
  Require-Admin

  # Built-in baseline checks (always)
  Test-SecurityOptionsLmLevel
  Test-SecurityOptionsUac

  # -------------------------
  # Desired compare / remediate (optional)
  # -------------------------

  $RunState.desiredLoaded = $false
  $RunState.desiredSource = Resolve-SecurityOptionsDesiredSource -Desired $DesiredJson -Config $ConfigPath
  $desired = Convert-ToDesiredObjectSafe -InputValue $RunState.desiredSource
  if ($null -ne $desired) { $RunState.desiredLoaded = $true }
}
function Invoke-Capability38MainPhase02 {
  param([hashtable]$RunState)
  if (-not $RunState.desiredLoaded) {
    Add-SecurityOptionsUnavailableDesiredFinding
    return
  }
  # Every entry is validated before the first value is compared, so a malformed one blocks all writes.
  $targets = @(foreach ($pathProperty in $desired.PSObject.Properties) { Get-SecurityOptionsDesiredTarget -PathProperty $pathProperty })
  foreach ($entry in $targets) { Invoke-SecurityOptionsDesiredValue -Path $entry.Path -Target $entry.Target }
  if (@($script:Drift | Where-Object { $_.Remediated }).Count -gt 0) { Set-SecurityOptionsBaselineResolved }
}
function Add-SecurityOptionsUnavailableDesiredFinding {
  if ([string]::IsNullOrWhiteSpace($DesiredJson) -and [string]::IsNullOrWhiteSpace($ConfigPath)) {
    Add-Finding -FindingList $script:Findings -Code 'SECOPT-DesiredNotProvided' -Severity 'Info' -Message 'No DesiredJson provided; running baseline checks only.' -TimestampLocal
  } else {
    Add-Finding -FindingList $script:Findings -Code 'SECOPT-DesiredSkipped' -Severity 'Low' -Message 'Desired compare/remediation skipped because desired state is not available.' -TimestampLocal
  }
}
function Get-SecurityOptionsDesiredTarget {
  param($PathProperty)
  $path = [string]$PathProperty.Name
  $values = $PathProperty.Value
  if ($values -isnot [System.Management.Automation.PSCustomObject]) {
    Add-Finding -FindingList $script:Findings -Code 'SECOPT-DesiredMalformed' -Severity 'Medium' -Message ("Desired JSON malformed at {0} (expected an object that names the values)." -f $path) -TimestampLocal
    return
  }
  if (@($values.PSObject.Properties).Count -eq 0) {
    Add-Finding -FindingList $script:Findings -Code 'SECOPT-DesiredEmptyPath' -Severity 'Low' -Message ("Desired JSON has no values under path: {0}" -f $path) -TimestampLocal
    return
  }
  foreach ($valueProperty in $values.PSObject.Properties) {
    $target = Resolve-SecurityOptionsDesiredValue -Path $path -ValueProperty $valueProperty
    if ($null -ne $target) { [pscustomobject]@{ Path = $path; Target = $target } }
  }
}
function Resolve-SecurityOptionsDesiredValue {
  param([string]$Path, $ValueProperty)
  $name = [string]$ValueProperty.Name
  try {
    $typeRaw = [string]$ValueProperty.Value.Type
    $valueRaw = $ValueProperty.Value.Value
  } catch {
    $typeRaw = $null
  }
  if ([string]::IsNullOrWhiteSpace($typeRaw)) {
    Add-Finding -FindingList $script:Findings -Code 'SECOPT-DesiredMalformed' -Severity 'Medium' -Message ("Desired JSON malformed at {0}\{1} (expected Type/Value)." -f $Path, $name) -TimestampLocal
    return $null
  }
  $type = Normalize-RegistryType -TypeRaw $typeRaw
  if (-not $type) {
    Add-Finding -FindingList $script:Findings -Code 'SECOPT-DesiredBadType' -Severity 'Medium' -Message ("Unsupported registry type '{0}' for {1}\{2}." -f $typeRaw, $Path, $name) -TimestampLocal
    return $null
  }
  try {
    $want = Normalize-ValueForType -Type $type -Value $valueRaw
  } catch {
    Add-Finding -FindingList $script:Findings -Code 'SECOPT-DesiredValueInvalid' -Severity 'Medium' -Message ("Desired value invalid for {0}\{1} (Type={2}): {3}" -f $Path, $name, $type, $_.Exception.Message) -TimestampLocal
    return $null
  }
  return [pscustomobject]@{ Name = $name; Type = $type; Value = $want }
}
function Get-NormalizedSecurityOptionCurrentValue {
  param([string]$Path, [string]$Name, [string]$Type, [AllowNull()]$Value)
  if ($null -eq $Value) { return $null }
  try {
    return Normalize-ValueForType -Type $Type -Value $Value
  } catch {
    Add-Finding -FindingList $script:Findings -Code 'SECOPT-CurrentNormalizeFailed' -Severity 'Low' -Message ("Could not normalize current value at {0}\{1} (Type={2}): {3}" -f $Path, $Name, $Type, $_.Exception.Message) -TimestampLocal
    return $Value
  }
}
function Test-SecurityOptionsDrift {
  param([string]$Path, $Target, [AllowNull()]$Value, [AllowNull()][string]$Kind)
  if ($Kind -and $Kind -ne $Target.Type) { return $true }
  $normalized = Get-NormalizedSecurityOptionCurrentValue -Path $Path -Name $Target.Name -Type $Target.Type -Value $Value
  return -not (Compare-Value -Type $Target.Type -Current $normalized -Desired $Target.Value)
}
function Invoke-SecurityOptionsDesiredValue {
  param([string]$Path, $Target)
  try {
    $have = Get-Reg -Path $Path -Name $Target.Name
    $kind = Get-RegKind -Path $Path -Name $Target.Name
  } catch {
    Add-Finding -FindingList $script:Findings -Code 'SECOPT-ReadFailed' -Severity 'Medium' -Message ("{0}\{1} could not be checked: {2}" -f $Path, $Target.Name, $_.Exception.Message) -TimestampLocal
    return
  }
  $row = [pscustomobject]@{
    Path = $Path
    Name = $Target.Name
    Type = $Target.Type
    Desired = $Target.Value
    Current = $have
    CurrentType = $kind
    Drift = Test-SecurityOptionsDrift -Path $Path -Target $Target -Value $have -Kind $kind
    Remediated = $false
    RemediateError = $null
  }
  if ($row.Drift) { Set-SecurityOptionDrift -Row $row }
  $script:Drift.Add($row) | Out-Null
}
function Get-SecurityOptionsAllowedKey {
  return @(
    'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
    'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0'
    'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\FipsAlgorithmPolicy'
    'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\pku2u'
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters'
    'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
    'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters'
    'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters'
    'HKLM:\SYSTEM\CurrentControlSet\Services\LDAP'
    'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager'
    'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Kernel'
    'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management'
    'HKLM:\SYSTEM\CurrentControlSet\Control\Print\Providers\LanMan Print Services\Servers'
  )
}
function Test-SecurityOptionsRemediationPathAllowed {
  param([string]$Path, [string]$Name, [string[]]$AllowedKey)
  # Exact keys only (subkeys such as Session Manager\KnownDLLs load code); values that name code to run are never written.
  $codeLoadingNames = @('ServiceDll', 'ServiceMain', 'ImagePath', 'Userinit', 'Shell', 'Taskman', 'AppSetup', 'VmApplet', 'GinaDLL',
    'System', 'UIHost', 'BootExecute', 'BootExecuteNoPnpSync', 'SetupExecute', 'Execute', 'PlatformExecute', 'S0InitialCommand',
    'PendingFileRenameOperations', 'PendingFileRenameOperations2', 'ExcludeFromKnownDlls', 'Authentication Packages',
    'Security Packages', 'Notification Packages', 'AppInit_DLLs', 'LoadAppInit_DLLs', 'Debugger', 'DllName',
    'ShellInfrastructure', 'ShellAppRuntime', 'mpnotify', 'BootShell')
  if ($codeLoadingNames -contains $Name -or $Name -match '^Auth\d+$') { return $false }
  return [bool](@($AllowedKey | Where-Object { $_ -ieq $Path }).Count)
}
function Set-SecurityOptionDrift {
  param($Row)
  Add-Finding -FindingList $script:Findings -Code 'SECOPT-Drift' -Severity 'Medium' -Message ("Drift detected: {0}\{1} Current='{2}' Desired='{3}' (Type={4})." -f $Row.Path, $Row.Name, $Row.Current, $Row.Desired, $Row.Type) -Extra @{ Path = $Row.Path; Name = $Row.Name; Current = $Row.Current; Desired = $Row.Desired; Type = $Row.Type } -TimestampLocal
  if ($Mode -ne 'Remediate' -or (Test-SecurityOptionsUnusable)) { return }
  if (-not (Test-SecurityOptionsRemediationPathAllowed -Path $Row.Path -Name $Row.Name -AllowedKey (Get-SecurityOptionsAllowedKey))) {
    $Row.RemediateError = 'Path or value is outside the Security Options remediation allowlist.'
    Add-Finding -FindingList $script:Findings -Code 'SECOPT-PathNotAllowed' -Severity 'High' -Message ("Remediation of {0}\{1} refused: remediation is limited to allowlisted Security Options keys and never writes values that load code." -f $Row.Path, $Row.Name) -TimestampLocal
    return
  }
  Write-SecurityOptionValue -Row $Row -Finding $script:Findings[$script:Findings.Count - 1]
}
function Get-SecurityOptionsActionText {
  param($Row)
  $was = if ($null -eq $Row.Current) { 'not set' } else { "'$($Row.Current)'" }
  $text = "Set to '$($Row.Desired)' ($($Row.Type)), was $was"
  if ($Row.Name -in 'RunAsPPL', 'RunAsPPLBoot', 'LsaCfgFlags' -and "$($Row.Desired)" -eq '1') { $text += ' (with UEFI lock: cannot be undone through the registry)' }
  return $text
}
# The old values are written next to the evidence before each change, so a failure midway leaves a record.
function Save-SecurityOptionsPreviousValue {
  param($Row)
  $script:Previous.Add([pscustomobject]@{ Path = $Row.Path; Name = $Row.Name; Type = $Row.CurrentType; Previous = $Row.Current; New = $Row.Desired })
  $evidence = if ($ExportPath) { $ExportPath } else { $OutputPath }
  if (-not $evidence) { return }
  try { Save-Json -InputObject $script:Previous.ToArray() -Path ('{0}.previous-values-{1}.json' -f $evidence, $script:PreviousStamp) }
  catch { Add-Finding -FindingList $script:Findings -Code 'SECOPT-PreviousValuesNotSaved' -Severity 'Low' -Message "The previous values are only in this result: $($_.Exception.Message)" -TimestampLocal }
}
function Write-SecurityOptionValue {
  param($Row, $Finding)
  if (-not $script:__EntryCmdlet.ShouldProcess("$($Row.Path)\$($Row.Name)", (Get-SecurityOptionsActionText -Row $Row))) { return }
  Save-SecurityOptionsPreviousValue -Row $Row
  try {
    Set-Reg -Path $Row.Path -Name $Row.Name -Type $Row.Type -Value $Row.Desired
    $now = Get-Reg -Path $Row.Path -Name $Row.Name
    if (Test-SecurityOptionsDrift -Path $Row.Path -Target ([pscustomobject]@{ Name = $Row.Name; Type = $Row.Type; Value = $Row.Desired }) -Value $now -Kind (Get-RegKind -Path $Row.Path -Name $Row.Name)) { throw 'The value read back differs.' }
    $Row.Remediated = $true
    $Finding | Add-Member -NotePropertyName Resolved -NotePropertyValue $true -Force
  } catch {
    $Row.RemediateError = $_.Exception.Message
    Add-Finding -FindingList $script:Findings -Code 'SECOPT-RemediateFailed' -Severity 'High' -Message ("Remediation failed at {0}\{1}: {2}" -f $Row.Path, $Row.Name, $_.Exception.Message) -TimestampLocal
  }
}
function Invoke-Capability38MainPhase03 {
  param([hashtable]$RunState)
  $summary = [pscustomobject]@{
    ComputerName  = $env:COMPUTERNAME
    Mode          = $Mode
    DesiredLoaded = $RunState.desiredLoaded
    FindingsCount = $script:Findings.Count
    DriftItems    = $script:Drift.Count
    Timestamp     = (Get-Date)
  }

  if ($ExportPath) { Invoke-ReportExport -FindingList $script:Findings -Summary $summary -Export { Export-SecurityOptionsCsv -Summary $summary -Path $ExportPath } }
}
function Export-SecurityOptionsCsv {
  param($Summary, [string]$Path)
  Save-CsvSet -Path $Path -Table @{ summary = @($Summary); findings = $script:Findings.ToArray(); current = $script:CurrentValues.ToArray(); drift = $script:Drift.ToArray() }
}
function Invoke-Capability38MainPhase04Step01 {
  param([hashtable]$RunState)
$findingsAL = ConvertTo-ArrayList -InputObject $script:Findings
    Write-ConsoleSummary -Summary $summary -Findings $findingsAL `
      -CustomFields ([ordered]@{
        Mode          = $Mode
        DesiredLoaded = $RunState.desiredLoaded
        DriftItems    = $script:Drift.Count
      })
    # Current values
    if ($script:CurrentValues.Count -gt 0) {
      Write-UiLine -Text '' -Color 'Gray'
      Write-UiLine -Text 'Current values:' -Color 'White'
      foreach ($cv in $script:CurrentValues) {
        $valText = Format-Value -Value $cv.Value
        Write-UiLine -Text ("  {0}\{1} = {2} ({3})" -f $cv.Path, $cv.Name, $valText, $cv.SourceHint) -Color 'Gray'
      }
    }
    # Drift (max 10)
    $RunState.topDrift = $script:Drift | Where-Object { $_.Drift } | Select-Object -First 10
    Write-UiLine -Text '' -Color 'Gray'
    Write-UiLine -Text 'Drift (max 10):' -Color 'White'
}

function Invoke-Capability38MainPhase04Step02 {
  param([hashtable]$RunState)
if (($RunState.topDrift | Measure-Object).Count -eq 0) {
      Write-UiLine -Text '  None' -Color 'Green'
    } else {
      foreach ($d in $RunState.topDrift) {
        $cur = Format-Value -Value $d.Current
        $des = Format-Value -Value $d.Desired
        $statusColor = if ($d.Remediated -eq $true) { [ConsoleColor]::Green } else { [ConsoleColor]::Yellow }
        $suffix = if ($d.RemediateError) { " ERROR: $($d.RemediateError)" } else { '' }
        Write-UiLine -Text ("  {0}\{1} ({2}) Current={3} Desired={4} Remediated={5}{6}" -f $d.Path, $d.Name, $d.Type, $cur, $des, $d.Remediated, $suffix) -Color $statusColor
      }
      if (($script:Drift | Where-Object { $_.Drift } | Measure-Object).Count -gt 10) {
        $extra = ($script:Drift | Where-Object { $_.Drift } | Measure-Object).Count - 10
        Write-UiLine -Text "  ... and $extra more drift item(s)" -Color 'DarkYellow'
      }
    }
}

function Invoke-Capability38MainPhase04 {
  param([hashtable]$RunState)
  if (-not $script:Quiet) {
    . Invoke-Capability38MainPhase04Step01 -RunState $RunState
. Invoke-Capability38MainPhase04Step02 -RunState $RunState
  }
}
function Invoke-Capability38Main {
  param($EntryCmdlet, [hashtable]$RunState)
  $script:__EntryCmdlet = $EntryCmdlet
  . Invoke-Capability38MainPhase01 -RunState $RunState
  . Invoke-Capability38MainPhase02 -RunState $RunState
  . Invoke-Capability38MainPhase03 -RunState $RunState
  . Invoke-Capability38MainPhase04 -RunState $RunState
}
. Invoke-Capability38Main -EntryCmdlet $PSCmdlet -RunState $RunState

# V2 output contract
function Get-Capability38ResultToken {
  $failed = (Test-SecurityOptionsUnusable) -or @($script:Drift | Where-Object { $_.RemediateError }).Count -gt 0
  return (Get-OpenFindingResultToken -Findings $script:Findings -Strict:$Strict -Failed:$failed)
}
$resultToken = Get-Capability38ResultToken
$v2Result = Get-V2ResultObject -ScriptName '38-SecurityOptions-Drift.ps1' -Mode $Mode -Result $resultToken -Findings (ConvertTo-ObjectArray -InputObject $script:Findings) -Summary $summary -Metadata @{ CurrentValues = [object[]]$script:CurrentValues; Drift = [object[]]$script:Drift; DesiredLoaded = $RunState.desiredLoaded; PreviousValues = [object[]]$script:Previous }
Write-ResultObject -ResultObject $v2Result -OutputFormat $OutputFormat -OutputPath $OutputPath
if ($PassThru) { $v2Result }
exit (Get-V2ExitCode -Result $resultToken)
