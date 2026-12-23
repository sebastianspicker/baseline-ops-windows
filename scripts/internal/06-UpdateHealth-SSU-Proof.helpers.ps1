#requires -version 5.1
<#
.SYNOPSIS
Provides private Update Health and servicing stack probes.
.DESCRIPTION
Encapsulates catalog loading, service and task operations, and bounded native evidence collection.
#>
function Get-SafeString {
  param($Value,[string]$Default)
  if ($null -eq $Value) { return $Default }
  $s = [string]$Value
  if ([string]::IsNullOrWhiteSpace($s)) { return $Default }
  return $s
}
function Normalize-VersionString {
  param([string]$s)
  if ([string]::IsNullOrWhiteSpace($s)) { return $null }
  $t = $s -replace '[A-Za-z_-]',' '
  $t = ($t -replace '[^\d\.]',' ').Trim()
  $m = [regex]::Matches($t,'\d+(\.\d+){1,3}') |
    Sort-Object { $_.Value.Length } -Descending |
    Select-Object -First 1
  if ($m) { try { return [version]$m.Value } catch { return $null } }
  try { return [version]$s } catch { return $null }
}
function Compare-Version {
  param([string]$a,[string]$b)
  $va = Normalize-VersionString $a
  $vb = Normalize-VersionString $b
  if (-not $va -or -not $vb) { return $null }
  if     ($va -lt $vb) { return -1 }
  elseif ($va -gt $vb) { return  1 }
  else                 { return  0 }
}
function Get-LegacyFinding {
  param([string]$Area,[ValidateSet('Info','Warning','Error')][string]$Severity,[string]$Message)
  [pscustomobject]@{
    Time     = (Get-Date).ToString('s')
    Area     = $Area
    Severity = $Severity
    Message  = $Message
  }
}
function Add-FindingToCanonical {
  # Map the compatibility payload to the shared finding contract.
  param([pscustomobject]$LegacyFinding)
  $c10Sev = switch ($LegacyFinding.Severity) { 'Error' { 'High' }; 'Warning' { 'Medium' }; default { 'Info' } }
  Add-Finding -FindingList $script:Findings -Code $LegacyFinding.Area -Severity $c10Sev -Message $LegacyFinding.Message -Extra @{ Time = $LegacyFinding.Time }
}
function Get-LegacyAction {
  param([string]$Target,[string]$Operation,[ValidateSet('Success','Failed','Skipped')][string]$Result,[string]$Message)
  [pscustomobject]@{
    Time      = (Get-Date).ToString('s')
    Target    = $Target
    Operation = $Operation
    Result    = $Result
    Message   = $Message
  }
}
function Add-ArrayList {
  param([System.Collections.ArrayList]$List,$Item)
  [void]$List.Add($Item)
}
function Add-ArrayListMany {
  param([System.Collections.ArrayList]$List,$Items)
  if ($null -eq $Items) { return }
  foreach($i in @($Items)) { [void]$List.Add($i) }
}
# -------------------------------- Service/Tasks helpers -----------------------------
function Get-ServiceStartName {
  # Get-Service reports "Automatic" for a delayed start too; only the registry holds that flag.
  param($Service)
  $start = $Service.StartType.ToString()
  if ($start -eq 'Automatic' -and (Get-RegDwordOrNull -Path "HKLM:\SYSTEM\CurrentControlSet\Services\$($Service.Name)" -Name 'DelayedAutostart') -eq 1) { return 'AutomaticDelayedStart' }
  return $start
}

function Invoke-ServiceStartTypeChange {
  [CmdletBinding(SupportsShouldProcess = $true)]
  param([string]$Name, [string]$StartType)

  if (-not $PSCmdlet.ShouldProcess($Name, "Set startup type to $StartType")) {
    return Get-LegacyAction -Target $Name -Operation SetStartupType -Result Skipped -Message 'ShouldProcess declined'
  }
  if ($StartType -eq 'AutomaticDelayedStart') {
    $native = Invoke-NativeCommand -Command sc.exe -Arguments @('config',$Name,'start=','delayed-auto') -ThrowOnError -CaptureOutput -TimeoutSeconds 30 -MaxOutputBytes 65536
    if ($native.TimedOut -or $native.OutputTruncated -or $native.StderrTruncated) { throw 'sc.exe output was incomplete or timed out.' }
    return Get-LegacyAction -Target $Name -Operation SetStartupType -Result Success -Message 'AutomaticDelayedStart (sc.exe delayed-auto)'
  }
  Set-Service -Name $Name -StartupType $StartType -ErrorAction Stop
  return Get-LegacyAction -Target $Name -Operation SetStartupType -Result Success -Message $StartType
}

function Set-ServiceStartType {
  [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
  param([string]$Name, [ValidateSet('Disabled','Manual','Automatic','AutomaticDelayedStart')][string]$StartType)
  $actions = New-Object System.Collections.ArrayList
  try {
    $action = Invoke-ServiceStartTypeChange -Name $Name -StartType $StartType
    if ($action.Result -eq 'Success') {
      $now = Get-ServiceStartName (Get-Service -Name $Name -ErrorAction Stop)
      if ($now -ne $StartType) { throw "The start type reads back as $now." }
    }
    Add-ArrayList $actions $action
  }
  catch { Add-ArrayList $actions (Get-LegacyAction -Target $Name -Operation SetStartupType -Result Failed -Message $_.Exception.Message) }
  return $actions
}

function Add-ServiceStartupDrift {
  param($Result, $Service, [string]$Name, [string]$ExpectedStart, [bool]$Remediate)
  $actual = Get-ServiceStartName $Service
  if ($actual -eq $ExpectedStart) { return }
  $Result.Ok = $false
  Add-ArrayList $Result.Drift (Get-LegacyFinding -Area ("Service:{0}" -f $Name) -Severity Warning -Message ("StartType={0} expected={1}" -f $actual,$ExpectedStart))
  if ($Remediate) { Add-ArrayListMany $Result.Actions (Set-ServiceStartType -Name $Name -StartType $ExpectedStart) }
}

function Add-ServiceStatusDrift {
  [CmdletBinding(SupportsShouldProcess = $true)]
  param($Result, $Service, [string]$Name, [string]$ExpectedState, [bool]$Remediate)
  $actual = $Service.Status.ToString()
  if ($actual -eq $ExpectedState) { return }
  $Result.Ok = $false
  Add-ArrayList $Result.Drift (Get-LegacyFinding -Area ("Service:{0}" -f $Name) -Severity Warning -Message ("State={0} expected={1}" -f $actual,$ExpectedState))
  if (-not $Remediate) { return }
  try {
    if (-not $PSCmdlet.ShouldProcess($Name, "Set service state to $ExpectedState")) {
      Add-ArrayList $Result.Actions (Get-LegacyAction -Target $Name -Operation SetState -Result Skipped -Message 'ShouldProcess declined')
      return
    }
    if ($ExpectedState -eq 'Running') { Start-Service -Name $Name -ErrorAction Stop }
    else { Stop-Service -Name $Name -Force -ErrorAction Stop }
    $now = (Get-Service -Name $Name -ErrorAction Stop).Status.ToString()
    if ($now -ne $ExpectedState) { throw "The service state reads back as $now." }
    Add-ArrayList $Result.Actions (Get-LegacyAction -Target $Name -Operation SetState -Result Success -Message $ExpectedState)
  }
  catch { Add-ArrayList $Result.Actions (Get-LegacyAction -Target $Name -Operation SetState -Result Failed -Message $_.Exception.Message) }
}

function Ensure-ServiceState {
  [CmdletBinding(SupportsShouldProcess = $true)]
  param(
    [string]$Name,
    [ValidateSet('Disabled','Manual','Automatic','AutomaticDelayedStart')][string]$Start,
    [ValidateSet('Running','Stopped')][string]$State,
    [switch]$Remediate
  )
  $result = [pscustomobject]@{ Ok = $true; Drift = [System.Collections.ArrayList]::new(); Actions = [System.Collections.ArrayList]::new() }
  try {
    $service = Get-Service -Name $Name -ErrorAction Stop
    Add-ServiceStartupDrift -Result $result -Service $service -Name $Name -ExpectedStart $Start -Remediate $Remediate
    Add-ServiceStatusDrift -Result $result -Service $service -Name $Name -ExpectedState $State -Remediate $Remediate
  }
  catch {
    $result.Ok = $false
    Add-ArrayList $result.Drift (Get-LegacyFinding -Area ("Service:{0}" -f $Name) -Severity Error -Message ("Not found or inaccessible: {0}" -f $_.Exception.Message))
  }
  return $result
}

function Get-TaskInfoUnder {
  param([string]$Folder)
  $list = New-Object System.Collections.ArrayList
  try {
    $tasks = Get-ScheduledTask -TaskPath $Folder -ErrorAction Stop
    foreach($t in $tasks){
      $state = [string]$t.State
      Add-ArrayList $list ([pscustomobject]@{
        Path    = ($t.TaskPath + $t.TaskName)
        Enabled = ($state -ne 'Disabled')
        State   = $state
      })
    }
  } catch {
    Write-Verbose ("Scheduled task enumeration failed for folder '{0}': {1}" -f $Folder,$_.Exception.Message)
  }
  return $list
}
function Enable-UpdateHealthTask {
  [CmdletBinding(SupportsShouldProcess = $true)]
  param([Parameter(Mandatory)]$Task)
  $action = @{ Target = '{0}{1}' -f $Task.TaskPath,$Task.TaskName; Operation = 'EnableTask' }
  if (-not $PSCmdlet.ShouldProcess($action.Target, 'Enable scheduled task')) { return Get-LegacyAction @action -Result 'Skipped' -Message 'ShouldProcess declined' }
  try {
    [void](Enable-ScheduledTask -TaskName $Task.TaskName -TaskPath $Task.TaskPath -ErrorAction Stop)
    if ([string](Get-ScheduledTask -TaskName $Task.TaskName -TaskPath $Task.TaskPath -ErrorAction Stop).State -eq 'Disabled') { throw 'The task is still disabled.' }
    return Get-LegacyAction @action -Result 'Success' -Message 'Enabled'
  } catch { return Get-LegacyAction @action -Result 'Failed' -Message $_.Exception.Message }
}
function Ensure-TasksEnabled {
  [CmdletBinding(SupportsShouldProcess = $true)]
  param([string]$Folder,[switch]$Remediate)
  $drift   = New-Object System.Collections.ArrayList
  $actions = New-Object System.Collections.ArrayList
  $ok = $true
  try {
    $tasks = Get-ScheduledTask -TaskPath $Folder -ErrorAction Stop
    foreach($t in $tasks){
      if ([string]$t.State -eq 'Disabled') {
        $ok = $false
        Add-ArrayList $drift (Get-LegacyFinding -Area ("Task:{0}{1}" -f $t.TaskPath,$t.TaskName) -Severity 'Warning' -Message 'Disabled')
        if ($Remediate) { Add-ArrayList $actions (Enable-UpdateHealthTask -Task $t) }
      }
    }
  } catch {
    $ok = $false
    Add-ArrayList $drift (Get-LegacyFinding -Area ("TaskFolder:{0}" -f $Folder) -Severity 'Error' -Message $_.Exception.Message)
  }
  [pscustomobject]@{ Ok=$ok; Drift=$drift; Actions=$actions }
}
# ------------------------------------ Catalog defaults -----------------------------
function Get-DefaultUpdateHealthProofPath {
  return Join-Path ([System.IO.Path]::GetTempPath()) 'UpdateHealth-SSU-Proof.json'
}

function Get-DefaultUpdateHealthCatalog {
  return @"
{
  "UpdateHealthTools": {
    "Require": true,
    "MinVersion": "5.0.0.0",
    "ServiceStartAllowed": ["Automatic","AutomaticDelayedStart"],
    "ServiceDesiredState": "Running",
    "EnsureTasksEnabled": true,
    "TaskFolder": "\\Microsoft\\UpdateHealthService\\"
  },
  "ServicingStack": {
    "MinVersion": "10.0.22621.3800"
  },
  "Proof": {
    "OutFile": null
  }
}
"@ | ConvertFrom-Json
}

function Get-UpdateHealthSection {
  # A missing section stays missing; a present one gets every key, so that strict mode can read it.
  param($Catalog, [string]$Name, [string[]]$Key)
  $property = $Catalog.PSObject.Properties[$Name]
  if (-not $property -or $null -eq $property.Value) { return $null }
  if ($property.Value -isnot [System.Management.Automation.PSCustomObject]) { throw "Update health catalog section is not an object: $Name" }
  foreach ($item in $Key) {
    if (-not $property.Value.PSObject.Properties[$item]) { $property.Value | Add-Member -NotePropertyName $item -NotePropertyValue $null }
  }
  return $property.Value
}

function Assert-UpdateHealthValue {
  param([string]$Name, $Value, [scriptblock]$Valid)
  if ($null -ne $Value -and -not (& $Valid $Value)) { throw "Update health catalog value is not allowed: $Name = '$Value'" }
}

function Assert-UpdateHealthToolsSection {
  param($Section)
  $version = { param($v) $v -is [string] -and $v -match '^\d+(\.\d+){1,3}$' }
  Assert-UpdateHealthValue -Name 'Require' -Value $Section.Require -Valid { param($v) $v -is [bool] }
  Assert-UpdateHealthValue -Name 'EnsureTasksEnabled' -Value $Section.EnsureTasksEnabled -Valid { param($v) $v -is [bool] }
  Assert-UpdateHealthValue -Name 'MinVersion' -Value $Section.MinVersion -Valid $version
  Assert-UpdateHealthValue -Name 'ServiceDesiredState' -Value $Section.ServiceDesiredState -Valid { param($v) $v -in @('Running', 'Stopped') }
  foreach ($start in @($Section.ServiceStartAllowed)) {
    Assert-UpdateHealthValue -Name 'ServiceStartAllowed' -Value $start -Valid { param($v) $v -in @('Automatic', 'AutomaticDelayedStart', 'Manual', 'Disabled') }
  }
  # The folder decides which tasks are enabled, so data cannot choose another one.
  Assert-UpdateHealthValue -Name 'TaskFolder' -Value $Section.TaskFolder -Valid { param($v) $v -eq '\Microsoft\UpdateHealthService\' }
}

function Assert-UpdateHealthCatalog {
  param($Catalog)
  $tools = Get-UpdateHealthSection -Catalog $Catalog -Name 'UpdateHealthTools' -Key 'Require', 'MinVersion', 'ServiceStartAllowed', 'ServiceDesiredState', 'EnsureTasksEnabled', 'TaskFolder'
  if ($tools) { Assert-UpdateHealthToolsSection -Section $tools }
  $stack = Get-UpdateHealthSection -Catalog $Catalog -Name 'ServicingStack' -Key 'MinVersion'
  if ($stack) { Assert-UpdateHealthValue -Name 'ServicingStack.MinVersion' -Value $stack.MinVersion -Valid { param($v) $v -is [string] -and $v -match '^\d+(\.\d+){1,3}$' } }
  $null = Get-UpdateHealthSection -Catalog $Catalog -Name 'Proof' -Key 'OutFile'
}

function Load-Catalog {
  param([string]$CatalogPath,[string]$ConfigPath,[object]$FallbackCatalog)
  $source = 'CatalogPath'
  $catalog = Read-RequiredJsonFile -Path $CatalogPath -Label 'Update health catalog'
  if ($null -eq $catalog) {
    $source = 'ConfigPath->CatalogPath'
    $catalog = Read-ConfiguredCatalog -ConfigPath $ConfigPath -Section 'UpdateHealth'
  }
  if ($null -eq $catalog) {
    return [pscustomobject]@{ Catalog = $FallbackCatalog; Meta = [pscustomobject]@{ CatalogLoaded = $false; CatalogSource = 'Default' } }
  }
  Assert-UpdateHealthCatalog -Catalog $catalog
  return [pscustomobject]@{ Catalog = $catalog; Meta = [pscustomobject]@{ CatalogLoaded = $true; CatalogSource = $source } }
}

# ------------------------------------ Probes ---------------------------------------
function Find-UhtRegistryPackage {
  foreach ($key in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall')) {
    try {
      foreach ($item in Get-ChildItem -LiteralPath $key -ErrorAction Stop) {
        $properties = Get-ItemProperty -LiteralPath $item.PSPath -ErrorAction SilentlyContinue
        # Many uninstall keys have no DisplayName.
        if ((Get-OptionalProperty -Object $properties -Name 'DisplayName') -match 'Microsoft Update Health Tools') { return $properties }
      }
    }
    catch {
      if ($_.CategoryInfo.Category -ne 'ObjectNotFound') { throw }
      Write-Verbose ("Update Health Tools registry key is missing: {0}" -f $key)
    }
  }
  return $null
}

function Set-UhtFileMetadata {
  param($Result)
  $baseDirs = @(
    [Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles),
    [Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFilesX86)
  ) | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | ForEach-Object { Join-Path $_ 'Microsoft Update Health Tools' }
  foreach ($directory in $baseDirs) {
    if ($Result.FileVersion) { break }
    try {
      if (-not (Test-Path -LiteralPath $directory)) { continue }
      $executable = Get-ChildItem -LiteralPath $directory -Filter *.exe -Recurse -File -ErrorAction SilentlyContinue | Sort-Object { $_.VersionInfo.FileVersionRaw } -Descending | Select-Object -First 1
      if ($executable) { $Result.FileVersion = $executable.VersionInfo.FileVersion }
      if (-not $Result.InstallLocation) { $Result.InstallLocation = $directory }
    }
    catch { Write-Verbose ("Update Health Tools install directory probe failed for '{0}': {1}" -f $directory,$_.Exception.Message) }
  }
}

function Get-UhtServiceInfo {
  try {
    $service = Get-Service -Name uhssvc -ErrorAction Stop
    return [ordered]@{ Name = $service.Name; StartType = (Get-ServiceStartName $service); Status = $service.Status.ToString() }
  }
  catch { return [ordered]@{ Name = 'uhssvc'; StartType = 'N/A'; Status = 'N/A' } }
}

function Get-UHT-Info {
  $result = [ordered]@{ Installed = $false; DisplayName = $null; DisplayVersion = $null; InstallDate = $null; InstallLocation = $null; Service = $null; Tasks = @(); FileVersion = $null; ProbeError = $null }
  $package = $null
  try { $package = Find-UhtRegistryPackage }
  catch { $result.ProbeError = $_.Exception.Message }
  if ($package) {
    $result.Installed = $true
    foreach ($name in @('DisplayName', 'DisplayVersion', 'InstallDate', 'InstallLocation')) { $result[$name] = Get-OptionalProperty -Object $package -Name $name }
  }
  Set-UhtFileMetadata -Result $result
  $result.Service = Get-UhtServiceInfo
  $result.Tasks = Get-TaskInfoUnder '\Microsoft\UpdateHealthService\'
  return $result
}

function Get-SsuRegistryInfo {
  try {
    $properties = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\Servicing' -ErrorAction Stop
    if ($properties.ServicingStackVersion) {
      return [ordered]@{ Version = [string]$properties.ServicingStackVersion; Source = 'Registry:ServicingStackVersion'; PackageIdentity = $null; InstalledOn = $null }
    }
  }
  catch { Write-Verbose ('SSU registry version probe failed: {0}' -f $_.Exception.Message) }
  return $null
}

function Assert-CompleteSsuDismResult {
  param($Result)
  if ($null -eq $Result -or -not $Result.Success -or $Result.TimedOut -or $Result.OutputTruncated -or $Result.StderrTruncated) {
    throw 'DISM SSU detection did not complete with complete output.'
  }
}

function Get-SsuPackageIdentity {
  param([string]$Line)
  $identity = (($Line -replace '^\s*\|\s*','') -replace '\s*\|\s*.*$','').Trim()
  if ([string]::IsNullOrWhiteSpace($identity)) { return ($Line -replace '.*:\s*','').Trim() }
  return $identity
}

function ConvertTo-ServicingStackBuild {
  # 10.0.22621.3800 and the package version 22621.3800.1.1 both mean build 22621, revision 3800.
  param([string]$Version)
  $parsed = $null
  if (-not [version]::TryParse($Version, [ref]$parsed)) { return $null }
  if ($parsed.Major -eq 10 -and $parsed.Minor -eq 0) {
    return [version]::new([Math]::Max(0, $parsed.Build), [Math]::Max(0, $parsed.Revision))
  }
  return [version]::new($parsed.Major, $parsed.Minor)
}

function Get-NewestInstalledSsuPackage {
  param($Output)
  $packages = foreach ($line in @($Output -split "`r?`n" | Where-Object { $_ -match 'Package_for_ServicingStack.*\|\s*Installed\s*\|' })) {
    $identity = Get-SsuPackageIdentity -Line $line
    $version = $null
    if ([version]::TryParse(($identity -split '~')[-1], [ref]$version)) { [pscustomobject]@{ Identity = $identity; Version = $version } }
  }
  return ($packages | Sort-Object Version -Descending | Select-Object -First 1)
}

function Get-SsuDismInfo {
  $result = [ordered]@{ Version = $null; Source = $null; PackageIdentity = $null; InstalledOn = $null }
  try {
    # /english keeps the state column readable on every display language.
    $dism = Invoke-NativeCommand -Command dism.exe -Arguments @('/english','/online','/get-packages','/format:table') -CaptureOutput -TimeoutSeconds 180 -MaxOutputBytes 1048576
    Assert-CompleteSsuDismResult -Result $dism
    $package = Get-NewestInstalledSsuPackage -Output $dism.Output
    if (-not $package) { return $result }
    $result.PackageIdentity = $package.Identity
    $result.Version = $package.Version.ToString()
    $result.Source = 'DISM:Get-Packages'
  }
  catch { Write-Verbose ('DISM SSU detection failed: {0}' -f $_.Exception.Message) }
  return $result
}

function Get-SSU-Info {
  $registry = Get-SsuRegistryInfo
  if ($registry) { return $registry }
  return Get-SsuDismInfo
}

function Get-WU-CoreServices {
  $names = @('UsoSvc','WaaSMedicSvc','wuauserv','DoSvc','BITS','cryptsvc')
  $list = New-Object System.Collections.ArrayList
  foreach($n in $names){
    try {
      $s = Get-Service -Name $n -ErrorAction Stop
      Add-ArrayList $list ([pscustomobject]@{ Name=$n; StartType=$s.StartType.ToString(); Status=$s.Status.ToString() })
    } catch {
      Add-ArrayList $list ([pscustomobject]@{ Name=$n; StartType='N/A'; Status='N/A' })
    }
  }
  return $list
}
