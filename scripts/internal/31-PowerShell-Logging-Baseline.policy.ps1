<#
.SYNOPSIS
Reads and judges the PowerShell logging policy for script 31.

.DESCRIPTION
DWORD policies count only with the DWORD registry type. PowerShell takes the module names from the value names below
ModuleLogging\ModuleNames, not from the data.
#>

# Get-ItemProperty also returns the PS* provider properties; only real registry values are module names.
function Get-ModuleNameValueNames {
  param($Item)
  return @($Item | Get-Member -MemberType NoteProperty | Select-Object -ExpandProperty Name | Where-Object { @('PSPath','PSParentPath','PSChildName','PSDrive','PSProvider') -notcontains $_ })
}

function Get-ModuleNamesConfigured {
  param([string]$ModuleNamesKeyPath)

  if (-not (Test-Path -LiteralPath $ModuleNamesKeyPath)) { return $null }

  $obj = Get-ItemProperty -LiteralPath $ModuleNamesKeyPath
  if ($null -eq $obj) { return $null }
  $result = [ordered]@{}
  foreach ($p in (Get-ModuleNameValueNames -Item $obj)) { $result[$p] = $obj.PSObject.Properties[$p].Value }

  if ($result.Count -eq 0) { return $null }
  return [pscustomobject]$result
}

function Get-SettingsForBase {
  param([string]$BasePath)

  $transPath = Join-Path $BasePath 'Transcription'
  $sbPath = Join-Path $BasePath 'ScriptBlockLogging'
  $modPath = Join-Path $BasePath 'ModuleLogging'
  # A refused key throws here instead of looking like a missing policy.
  $null = Test-Path -LiteralPath $BasePath

  [pscustomobject]@{
    PolicyBasePath                                 = $BasePath
    Transcription_EnableTranscripting              = Get-RegDwordOrNull -Path $transPath -Name 'EnableTranscripting'
    Transcription_OutputDirectory                  = Get-RegValue -Path $transPath -Name 'OutputDirectory'
    Transcription_EnableInvocationHeader           = Get-RegDwordOrNull -Path $transPath -Name 'EnableInvocationHeader'
    ScriptBlock_EnableScriptBlockLogging           = Get-RegDwordOrNull -Path $sbPath -Name 'EnableScriptBlockLogging'
    ScriptBlock_EnableScriptBlockInvocationLogging = Get-RegDwordOrNull -Path $sbPath -Name 'EnableScriptBlockInvocationLogging'
    Module_EnableModuleLogging                     = Get-RegDwordOrNull -Path $modPath -Name 'EnableModuleLogging'
    ModuleNames_Configured                         = Get-ModuleNamesConfigured -ModuleNamesKeyPath (Join-Path $modPath 'ModuleNames')
  }
}

# HKLM wins when present.
function Get-EffectiveSettings {
  param([pscustomobject]$HKLM, [pscustomobject]$HKCU)

  $effective = [ordered]@{}
  foreach ($property in $HKLM.PSObject.Properties) {
    $value = $property.Value
    if ($null -eq $value) { $value = $HKCU.($property.Name) }
    $effective[$property.Name] = $value
  }
  return [pscustomobject]$effective
}

# $null with a finding when the policy cannot be read.
function Get-PowerShellLoggingState {
  param([Parameter(Mandatory)][switch]$IncludeHKCU, [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[object]]$Findings)

  try {
    $machine = Get-SettingsForBase -BasePath 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell'
    $user = if ($IncludeHKCU) { Get-SettingsForBase -BasePath 'HKCU:\SOFTWARE\Policies\Microsoft\Windows\PowerShell' }
    $effective = if ($user) { Get-EffectiveSettings -HKLM $machine -HKCU $user } else { $machine }
    return [pscustomobject]@{ HKLM = $machine; HKCU = $user; Effective = $effective }
  } catch {
    Add-Finding -FindingList $Findings -Code 'PSLOG-QueryFailed' -Severity 'High' -Message ("PowerShell logging policy could not be checked: {0}" -f $_.Exception.Message)
  }
}

function Get-MissingModuleName {
  param([AllowNull()]$Configured, [Parameter(Mandatory)][string[]]$Wanted)

  $names = @(if ($Configured) { $Configured.PSObject.Properties | ForEach-Object { $_.Name } })
  if ($names -contains '*') { return }
  $Wanted | Where-Object { $names -notcontains $_ }
}

function Test-TranscriptDirectoryValue {
  param([AllowNull()][string]$Current, [Parameter(Mandatory)][string]$Target)

  if ([string]::IsNullOrWhiteSpace($Current)) { return $false }
  # An expandable value is already expanded here; PowerShell takes variables in a plain text value literally.
  return ($Current.TrimEnd('\', '/') -eq $Target.TrimEnd('\', '/'))
}

function Add-PowerShellLoggingSwitchFinding {
  param($Current, $Target, [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[object]]$Findings)

  $checks = @(
    @($Target.EnableTranscription, 'Transcription_EnableTranscripting', 'PSLOG-TranscriptionOff', 'Medium', 'Transcription'),
    @(($Target.EnableTranscription -and $Target.EnableInvocationHeader), 'Transcription_EnableInvocationHeader', 'PSLOG-InvocationHeaderOff', 'Low', 'Invocation Header'),
    @($Target.EnableScriptBlockLogging, 'ScriptBlock_EnableScriptBlockLogging', 'PSLOG-ScriptBlockOff', 'Medium', 'Script Block Logging'),
    @(($Target.EnableScriptBlockLogging -and $Target.EnableScriptBlockInvocationLogging), 'ScriptBlock_EnableScriptBlockInvocationLogging', 'PSLOG-ScriptBlockInvocationOff', 'Low', 'Script Block Invocation Logging'),
    @($Target.EnableModuleLogging, 'Module_EnableModuleLogging', 'PSLOG-ModuleLoggingOff', 'Low', 'Module Logging')
  )
  foreach ($check in $checks) {
    if ($check[0] -and $Current.($check[1]) -ne 1) {
      Add-Finding -FindingList $Findings -Code $check[2] -Severity $check[3] -Message "$($check[4]) is not enabled (effective policy)."
    }
  }
}

function Add-PowerShellLoggingTargetFinding {
  param($Current, $Target, [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[object]]$Findings)

  if ($Target.EnableModuleLogging) {
    $missing = @(Get-MissingModuleName -Configured $Current.ModuleNames_Configured -Wanted $Target.ModuleNames)
    if ($missing.Count -gt 0) {
      Add-Finding -FindingList $Findings -Code 'PSLOG-ModuleNamesMissing' -Severity 'Medium' -Message ("Module Logging does not name these modules: {0}." -f ($missing -join ', '))
    }
  }
  if ($Target.EnableTranscription -and -not (Test-TranscriptDirectoryValue -Current $Current.Transcription_OutputDirectory -Target $Target.TranscriptOutputDirectory)) {
    Add-Finding -FindingList $Findings -Code 'PSLOG-TranscriptDirectoryMismatch' -Severity 'Medium' -Message ("Transcripts go to '{0}', expected '{1}'." -f $Current.Transcription_OutputDirectory, $Target.TranscriptOutputDirectory)
  }
}

# Remediate only: a drift finding whose effective value now matches the target is resolved.
function Set-PowerShellLoggingResolvedFindings {
  param($FindingList, $After, [bool]$WriteFailed, $Target)
  if ($WriteFailed) { return }
  $settingByCode = @{ 'PSLOG-TranscriptionOff' = 'Transcription_EnableTranscripting'; 'PSLOG-InvocationHeaderOff' = 'Transcription_EnableInvocationHeader'
    'PSLOG-ScriptBlockOff' = 'ScriptBlock_EnableScriptBlockLogging'; 'PSLOG-ScriptBlockInvocationOff' = 'ScriptBlock_EnableScriptBlockInvocationLogging'
    'PSLOG-ModuleLoggingOff' = 'Module_EnableModuleLogging' }
  foreach ($finding in @($FindingList)) {
    $code = [string]$finding.Code
    if (Test-PowerShellLoggingFindingFixed -Code $code -Setting $settingByCode[$code] -After $After -Target $Target) { $finding | Add-Member -NotePropertyName Resolved -NotePropertyValue $true -Force }
  }
}

function Test-PowerShellLoggingFindingFixed {
  param([string]$Code, [AllowNull()][string]$Setting, $After, $Target)

  if ($Setting) {
    $value = $After.PSObject.Properties[$Setting]
    return [bool]($value -and $value.Value -eq 1)
  }
  if (-not $Target) { return $false }
  if ($Code -eq 'PSLOG-ModuleNamesMissing') { return (@(Get-MissingModuleName -Configured $After.ModuleNames_Configured -Wanted $Target.ModuleNames).Count -eq 0) }
  if ($Code -eq 'PSLOG-TranscriptDirectoryMismatch') { return (Test-TranscriptDirectoryValue -Current $After.Transcription_OutputDirectory -Target $Target.TranscriptOutputDirectory) }
  if ($Code -eq 'PSLOG-TranscriptDirMissing') { return (Test-Path -LiteralPath $Target.TranscriptOutputDirectory) }
  return $false
}
