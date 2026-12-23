<#
.SYNOPSIS
Desired PowerShell logging settings for script 31.

.DESCRIPTION
Merges built-in defaults, the configuration file and command-line parameters. A file or value that cannot be used is a
finding and blocks every change. The file never chooses the transcript folder.
#>

function Normalize-ModuleNames {
  param([object]$Names)
  $seen = @{}
  $clean = @(foreach ($name in @($Names)) {
      $value = ([string]$name).Trim()
      if ($value.Length -gt 0 -and -not $seen.ContainsKey($value)) { $seen[$value] = $true; $value }
    })
  if ($clean.Count -eq 0) { return @('*') }
  return $clean
}

function Try-ParseBool {
  param(
    [AllowNull()][object]$Value,
    [ref]$Parsed
  )

  $Parsed.Value = $null
  if ($Value -is [bool]) { $Parsed.Value = $Value; return $true }
  $normalized = ([string]$Value).Trim().ToLowerInvariant()
  if (@('true', '$true', 'yes', 'y', 'on', 'enable', 'enabled', '1') -contains $normalized) { $Parsed.Value = $true; return $true }
  if (@('false', '$false', 'no', 'n', 'off', 'disable', 'disabled', '0') -contains $normalized) { $Parsed.Value = $false; return $true }
  return $false
}

function Get-PowerShellLoggingDefault {
  $commonApplicationData = [Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData)
  if ([string]::IsNullOrWhiteSpace($commonApplicationData)) { throw 'CommonApplicationData could not be resolved.' }
  [pscustomobject]@{
    TranscriptOutputDirectory          = Join-Path $commonApplicationData 'PowerShellTranscripts'
    EnableTranscription                = $true
    EnableInvocationHeader             = $true
    EnableScriptBlockLogging           = $true
    EnableScriptBlockInvocationLogging = $false
    EnableModuleLogging                = $true
    ModuleNames                        = @('*')
  }
}

function Get-PowerShellLoggingSwitchName {
  return @('EnableTranscription', 'EnableInvocationHeader', 'EnableScriptBlockLogging', 'EnableScriptBlockInvocationLogging', 'EnableModuleLogging')
}

# Throws when a value of the configuration file has the wrong type.
function Set-PowerShellLoggingFileValue {
  param([Parameter(Mandatory)]$Settings, [Parameter(Mandatory)]$Json)

  foreach ($name in (Get-PowerShellLoggingSwitchName)) {
    $raw = Get-OptionalProperty -Object $Json -Name $name
    if ($null -eq $raw) { continue }
    $parsed = $null
    if (-not (Try-ParseBool -Value $raw -Parsed ([ref]$parsed))) { throw "$name in the configuration file must be true or false." }
    $Settings.$name = $parsed
  }
  $names = Get-OptionalProperty -Object $Json -Name 'ModuleNames'
  if ($null -ne $names) {
    if (@($names | Where-Object { $_ -isnot [string] -or [string]::IsNullOrWhiteSpace($_) }).Count -gt 0) { throw 'ModuleNames in the configuration file must be module names.' }
    $Settings.ModuleNames = Normalize-ModuleNames -Names $names
  }
}

function Import-PowerShellLoggingFile {
  param([Parameter(Mandatory)]$Settings, [AllowNull()][AllowEmptyString()][string]$Path, [AllowNull()][AllowEmptyString()][string]$CommonPath)

  if ($Path -and $CommonPath -and $Path -ne $CommonPath) { throw '-ConfigJsonPath and -ConfigPath name different files.' }
  if (-not $Path) { $Path = $CommonPath }
  $json = Read-RequiredJsonFile -Path $Path -Label 'Config JSON'
  if ($null -eq $json) { return }
  Set-PowerShellLoggingFileValue -Settings $Settings -Json $json
  $null = Resolve-OperatorControlledOutputPath -DefaultPath $Settings.TranscriptOutputDirectory `
    -ConfiguredPath (Get-OptionalProperty -Object $json -Name 'TranscriptOutputDirectory') -SettingName 'TranscriptOutputDirectory'
}

# Returns $false when a given parameter value cannot be used.
function Set-PowerShellLoggingParameterValue {
  param(
    [Parameter(Mandatory)]$Settings,
    [Parameter(Mandatory)][System.Collections.IDictionary]$Bound,
    [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[object]]$Findings
  )

  $usable = $true
  foreach ($name in (Get-PowerShellLoggingSwitchName)) {
    if (-not $Bound.ContainsKey($name)) { continue }
    $parsed = $null
    if (Try-ParseBool -Value $Bound[$name] -Parsed ([ref]$parsed)) { $Settings.$name = $parsed; continue }
    $usable = $false
    Add-Finding -FindingList $Findings -Code 'PSLOG-InvalidBoolParameter' -Severity 'High' -Message "Invalid boolean parameter '$name'."
  }
  if ($Bound.ContainsKey('ModuleNames')) { $Settings.ModuleNames = Normalize-ModuleNames -Names $Bound['ModuleNames'] }
  $folder = [string]$Bound['TranscriptOutputDirectory']
  if (-not $folder) { return $usable }
  $Settings.TranscriptOutputDirectory = $folder
  return ((Test-TranscriptFolderParameter -Path $folder -Findings $Findings) -and $usable)
}

function Test-TranscriptFolderParameter {
  param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[object]]$Findings)

  if (Test-TranscriptFullPath -Path $Path) { return $true }
  Add-Finding -FindingList $Findings -Code 'PSLOG-InvalidTranscriptDirectory' -Severity 'High' -Message "-TranscriptOutputDirectory must be a full path such as C:\Logs or \\server\share; variables such as %ProgramData% are not expanded: $Path"
  return $false
}

function Get-PowerShellLoggingSettings {
  param(
    [Parameter(Mandatory)][System.Collections.IDictionary]$Bound,
    [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[object]]$Findings
  )

  $settings = Get-PowerShellLoggingDefault
  $path = [string]$Bound['ConfigJsonPath']
  $commonPath = [string]$Bound['ConfigPath']
  $usable = $true
  try {
    Import-PowerShellLoggingFile -Settings $settings -Path $path -CommonPath $commonPath
  } catch {
    $usable = $false
    $status = (Read-JsonFileWithStatus -Path $(if ($path) { $path } else { $commonPath })).Meta.Status
    $code = if ($status -in 'Missing', 'Empty') { "PSLOG-ConfigJson$status" } else { 'PSLOG-ConfigJsonInvalid' }
    Add-Finding -FindingList $Findings -Code $code -Severity 'High' -Message $_.Exception.Message
  }
  if (-not (Set-PowerShellLoggingParameterValue -Settings $settings -Bound $Bound -Findings $Findings)) { $usable = $false }
  [pscustomobject]@{ Target = $settings; Usable = $usable }
}
