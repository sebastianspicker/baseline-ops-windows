<#
.SYNOPSIS
Registry changes for script 31.

.DESCRIPTION
One confirmation per value with the old and the new value. The old value is recorded before the write, a refused write
is a finding, and every write is read back.
#>

function Add-RegistryWriteFailureFinding {
  param(
    [Parameter(Mandatory)][string]$Path,
    [Parameter(Mandatory)][string]$Name,
    [Parameter(Mandatory)][object]$Value,
    [Parameter(Mandatory)][hashtable]$RunState,
    [string]$Reason = 'Hardening not applied.'
  )

  $RunState.registryWriteFailed = $true
  Add-Finding -FindingList $RunState.Findings -Code 'PSLOG-RegWriteFailed' -Severity 'High' `
    -Message ("Failed to write PowerShell logging registry value '{0}' at '{1}'. {2}" -f $Name, $Path, $Reason) `
    -Extra @{ Path = $Path; Name = $Name; Value = $Value }
}

function Get-PowerShellLoggingValue {
  param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$Name, [switch]$AsDword)

  if ($AsDword) { return Get-RegDwordOrNull -Path $Path -Name $Name }
  return Get-RegValue -Path $Path -Name $Name
}

# Value and registry type as they are stored, with variables, so that both can be restored.
function Get-PowerShellLoggingOldValue {
  param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$Name)

  try { $item = Get-Item -LiteralPath $Path -ErrorAction Stop } catch { return $null, $null }
  if (@($item.GetValueNames()) -notcontains $Name) { return $null, $null }
  return $item.GetValue($Name, $null, 'DoNotExpandEnvironmentNames'), [string]$item.GetValueKind($Name)
}

function Write-PowerShellLoggingValue {
  param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][object]$Value)

  if ($Value -is [int]) { return Set-RegDword -Path $Path -Name $Name -Value $Value -Confirm:$false }
  return Set-RegString -Path $Path -Name $Name -Value $Value -Confirm:$false
}

# An [int] is written as REG_DWORD, everything else as REG_SZ.
function Set-PowerShellLoggingValue {
  param(
    [Parameter(Mandatory)][string]$Path,
    [Parameter(Mandatory)][string]$Name,
    [Parameter(Mandatory)][object]$Value,
    [Parameter(Mandatory)]$Cmdlet,
    [Parameter(Mandatory)][hashtable]$RunState
  )

  $isDword = $Value -is [int]
  $current = Get-PowerShellLoggingValue -Path $Path -Name $Name -AsDword:$isDword
  if ($null -ne $current -and $current -ceq $Value) { return }
  $previous, $previousType = Get-PowerShellLoggingOldValue -Path $Path -Name $Name
  if (-not $Cmdlet.ShouldProcess("$Path\$Name", "Set to '$Value' (now '$previous')")) { return }
  $RunState.Previous.Add([pscustomobject]@{ Path = $Path; Name = $Name; Previous = $previous; PreviousType = $previousType; Value = $Value })
  try {
    $written = Write-PowerShellLoggingValue -Path $Path -Name $Name -Value $Value
    if (-not $written -or (Get-PowerShellLoggingValue -Path $Path -Name $Name -AsDword:$isDword) -cne $Value) { throw 'The value did not take effect.' }
  } catch {
    Add-RegistryWriteFailureFinding -Path $Path -Name $Name -Value $Value -RunState $RunState -Reason $_.Exception.Message
  }
}

function Set-PowerShellTranscriptionPolicy {
  param([Parameter(Mandatory)]$Target, [Parameter(Mandatory)]$Cmdlet, [Parameter(Mandatory)][hashtable]$RunState)

  if (-not (Initialize-TranscriptDirectory -Path $Target.TranscriptOutputDirectory -Cmdlet $Cmdlet -Findings $RunState.Findings)) { return }
  $path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription'
  $write = @{ Path = $path; Cmdlet = $Cmdlet; RunState = $RunState }
  # The folder first, so that transcription never starts with another destination.
  Set-PowerShellLoggingValue @write -Name 'OutputDirectory' -Value $Target.TranscriptOutputDirectory
  $folder = Get-RegValue -Path $path -Name 'OutputDirectory'
  if (-not $WhatIfPreference -and -not (Test-TranscriptDirectoryValue -Current $folder -Target $Target.TranscriptOutputDirectory)) { return }
  Set-PowerShellLoggingValue @write -Name 'EnableTranscripting' -Value 1
  if ($Target.EnableInvocationHeader) { Set-PowerShellLoggingValue @write -Name 'EnableInvocationHeader' -Value 1 }
}

function Set-PowerShellScriptBlockPolicy {
  param([Parameter(Mandatory)]$Target, [Parameter(Mandatory)]$Cmdlet, [Parameter(Mandatory)][hashtable]$RunState)

  $write = @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'; Cmdlet = $Cmdlet; RunState = $RunState }
  Set-PowerShellLoggingValue @write -Name 'EnableScriptBlockLogging' -Value 1
  if ($Target.EnableScriptBlockInvocationLogging) { Set-PowerShellLoggingValue @write -Name 'EnableScriptBlockInvocationLogging' -Value 1 }
}

# PowerShell reads the module names from the value names. Other names stay: removing one would log less than before.
function Set-PowerShellModulePolicy {
  param([Parameter(Mandatory)]$Target, [Parameter(Mandatory)]$Cmdlet, [Parameter(Mandatory)][hashtable]$RunState)

  $path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging'
  $namesPath = "$path\ModuleNames"
  foreach ($name in $Target.ModuleNames) { Set-PowerShellLoggingValue -Path $namesPath -Name $name -Value ([string]$name) -Cmdlet $Cmdlet -RunState $RunState }
  Set-PowerShellLoggingValue -Path $path -Name 'EnableModuleLogging' -Value 1 -Cmdlet $Cmdlet -RunState $RunState
}

function Invoke-PowerShellLoggingRemediation {
  param([Parameter(Mandatory)]$Target, [Parameter(Mandatory)]$Cmdlet, [Parameter(Mandatory)][hashtable]$RunState)

  if ($Target.EnableTranscription) { Set-PowerShellTranscriptionPolicy -Target $Target -Cmdlet $Cmdlet -RunState $RunState }
  if ($Target.EnableScriptBlockLogging) { Set-PowerShellScriptBlockPolicy -Target $Target -Cmdlet $Cmdlet -RunState $RunState }
  if ($Target.EnableModuleLogging) { Set-PowerShellModulePolicy -Target $Target -Cmdlet $Cmdlet -RunState $RunState }
}
