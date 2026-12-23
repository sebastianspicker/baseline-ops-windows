#requires -version 5.1
<#
.SYNOPSIS
Provides private Windows Update for Business policy helpers.
.DESCRIPTION
Loads trusted catalog data and performs individual registry policy operations for the public proofing capability.
#>

function Get-REG {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)][string]$Path,
    [Parameter(Mandatory)][string]$Name
  )
  # Only a missing key or value reads as $null; a refused query stops the run.
  try { $item = Get-ItemProperty -Path $Path -ErrorAction Stop }
  catch {
    if ($_.CategoryInfo.Category -eq 'ObjectNotFound') { return $null }
    throw
  }
  return (Get-OptionalProperty -Object $item -Name $Name)
}

function Set-WufbDword {
  [CmdletBinding(SupportsShouldProcess = $true)]
  param(
    [Parameter(Mandatory)][string]$Path,
    [Parameter(Mandatory)][string]$Name,
    [Parameter(Mandatory)][int]$Value,
    [switch]$Remediate
  )

  $cur = Get-REG -Path $Path -Name $Name

  if ($cur -eq $Value) {
    return [pscustomobject]@{ Ok=$true; Changed=$false; Drift=$false; Message=$null; Path=$Path; Name=$Name; Current=$cur; Desired=$Value; Action='None' }
  }

  if (-not $Remediate) {
    return [pscustomobject]@{ Ok=$true; Changed=$false; Drift=$true; Message="$Path\$Name drift ($cur != $Value)"; Path=$Path; Name=$Name; Current=$cur; Desired=$Value; Action='Detect' }
  }

  if (-not $PSCmdlet.ShouldProcess("$Path\$Name", "Set DWORD value")) {
    return [pscustomobject]@{ Ok=$true; Changed=$false; Drift=$true; Message="Skipped setting $Path\$Name due to confirmation/WhatIf."; Path=$Path; Name=$Name; Current=$cur; Desired=$Value; Action='Skipped' }
  }

  try {
    Ensure-RegistryKey -Path $Path
    New-ItemProperty -Path $Path -Name $Name -PropertyType DWord -Value $Value -Force -ErrorAction Stop | Out-Null
    if ((Get-REG -Path $Path -Name $Name) -ne $Value) { throw 'the value reads back differently' }
    $was = $(if ($null -eq $cur) { 'not set' } else { $cur })
    return [pscustomobject]@{ Ok=$true; Changed=$true; Drift=$false; Message="Set $Path\$Name=$Value (was $was)"; Path=$Path; Name=$Name; Current=$cur; Desired=$Value; Action='SetDword' }
  } catch {
    return [pscustomobject]@{ Ok=$false; Changed=$false; Drift=$false; Message="Set $Path\$Name failed: $($_.Exception.Message)"; Path=$Path; Name=$Name; Current=$cur; Desired=$Value; Action='Error' }
  }
}

function Set-REGSZ {
  [CmdletBinding(SupportsShouldProcess = $true)]
  param(
    [Parameter(Mandatory)][string]$Path,
    [Parameter(Mandatory)][string]$Name,
    [Parameter(Mandatory)][string]$Value,
    [switch]$Remediate
  )

  $cur = Get-REG -Path $Path -Name $Name

  if ($cur -eq $Value) {
    return [pscustomobject]@{ Ok=$true; Changed=$false; Drift=$false; Message=$null; Path=$Path; Name=$Name; Current=$cur; Desired=$Value; Action='None' }
  }

  if (-not $Remediate) {
    return [pscustomobject]@{ Ok=$true; Changed=$false; Drift=$true; Message="$Path\$Name drift ($cur != '$Value')"; Path=$Path; Name=$Name; Current=$cur; Desired=$Value; Action='Detect' }
  }

  if (-not $PSCmdlet.ShouldProcess("$Path\$Name", "Set string value")) {
    return [pscustomobject]@{ Ok=$true; Changed=$false; Drift=$true; Message="Skipped setting $Path\$Name due to confirmation/WhatIf."; Path=$Path; Name=$Name; Current=$cur; Desired=$Value; Action='Skipped' }
  }

  try {
    Ensure-RegistryKey -Path $Path
    New-ItemProperty -Path $Path -Name $Name -PropertyType String -Value $Value -Force -ErrorAction Stop | Out-Null
    if ((Get-REG -Path $Path -Name $Name) -ne $Value) { throw 'the value reads back differently' }
    $was = $(if ($null -eq $cur) { 'not set' } else { $cur })
    return [pscustomobject]@{ Ok=$true; Changed=$true; Drift=$false; Message="Set $Path\$Name='$Value' (was $was)"; Path=$Path; Name=$Name; Current=$cur; Desired=$Value; Action='SetString' }
  } catch {
    return [pscustomobject]@{ Ok=$false; Changed=$false; Drift=$false; Message="Set $Path\$Name failed: $($_.Exception.Message)"; Path=$Path; Name=$Name; Current=$cur; Desired=$Value; Action='Error' }
  }
}

function Remove-REGValue {
  [CmdletBinding(SupportsShouldProcess = $true)]
  param(
    [Parameter(Mandatory)][string]$Path,
    [Parameter(Mandatory)][string]$Name,
    [switch]$Remediate
  )

  $cur = Get-REG -Path $Path -Name $Name

  if ($null -eq $cur) {
    return [pscustomobject]@{ Ok=$true; Changed=$false; Drift=$false; Message=$null; Path=$Path; Name=$Name; Current=$cur; Desired=$null; Action='None' }
  }

  if (-not $Remediate) {
    return [pscustomobject]@{ Ok=$true; Changed=$false; Drift=$true; Message="$Path\$Name should be absent, but is present ($cur)"; Path=$Path; Name=$Name; Current=$cur; Desired=$null; Action='Detect' }
  }

  if (-not $PSCmdlet.ShouldProcess("$Path\$Name", "Remove registry value")) {
    return [pscustomobject]@{ Ok=$true; Changed=$false; Drift=$true; Message="Skipped removing $Path\$Name due to confirmation/WhatIf."; Path=$Path; Name=$Name; Current=$cur; Desired=$null; Action='Skipped' }
  }

  try {
    Remove-ItemProperty -Path $Path -Name $Name -Force -ErrorAction Stop
    if ($null -ne (Get-REG -Path $Path -Name $Name)) { throw 'the value is still present' }
    return [pscustomobject]@{ Ok=$true; Changed=$true; Drift=$false; Message="Removed $Path\$Name (was $cur)"; Path=$Path; Name=$Name; Current=$cur; Desired=$null; Action='RemoveValue' }
  } catch {
    return [pscustomobject]@{ Ok=$false; Changed=$false; Drift=$false; Message="Remove $Path\$Name failed: $($_.Exception.Message)"; Path=$Path; Name=$Name; Current=$cur; Desired=$null; Action='Error' }
  }
}

function Add-Result {
  [CmdletBinding()]
  param([Parameter(Mandatory)][pscustomobject]$Result, [Parameter(Mandatory)]$RunState)

  $RunState.Operations.Add($Result) | Out-Null
  if ($Result.Message -and $Result.Changed) { $RunState.Changes.Add($Result.Message) | Out-Null }
  if ($Result.Message -and $Result.Drift) { $RunState.Drifts.Add($Result.Message) | Out-Null }
  if (-not $Result.Ok) { $RunState.Ok = $false }
}

# -----------------------------
# Catalog defaults + loader
# -----------------------------

function Get-WufbTrustedDataRoot {
  $root = [Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData)
  if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) { $root = [IO.Path]::GetTempPath() }
  if ([string]::IsNullOrWhiteSpace($root)) { throw 'CommonApplicationData could not be resolved.' }
  return [IO.Path]::GetFullPath($root)
}

function Get-DefaultCatalog {
  [CmdletBinding()]
  param()

  $defaultProof = Join-Path (Get-WufbTrustedDataRoot) 'WUfB-Proofing\proof.json'

  return [pscustomobject]@{
    UpdateSource = 'WUfB'
    WSUS = [pscustomobject]@{ WUServer = $null; WUStatusServer = $null }
    AllowMU = $true
    Deferrals = [pscustomobject]@{ FeatureDays = 30; QualityDays = 7 }
    TargetRelease = [pscustomobject]@{ Enable = $false; ProductVersion = 'Windows 11'; TargetReleaseVersionInfo = '24H2' }
    ActiveHours = [pscustomobject]@{ Enable = $true; Start = 8; End = 18 }
    DeliveryOptimization = [pscustomobject]@{ DownloadMode = 0 }
    Proof = [pscustomobject]@{ OutFile = $defaultProof }
  }
}

function Load-Catalog {
  [CmdletBinding()]
  param([string]$CatalogPath, [string]$ConfigPath, [System.Collections.Generic.List[string]]$Notes)

  $catalog = Read-RequiredJsonFile -Path $CatalogPath -Label 'WUfB catalog'
  if ($null -ne $catalog) { $Notes.Add('Catalog loaded from CatalogPath.'); return $catalog }
  $catalog = Read-ConfiguredCatalog -ConfigPath $ConfigPath -Section 'WUfB'
  if ($null -ne $catalog) { $Notes.Add('Catalog loaded from ConfigPath reference.'); return $catalog }
  $Notes.Add('No catalog/config provided. Using defaults.')
  return Get-DefaultCatalog
}

function Assert-WufbSetting {
  # A value may be missing (the default applies), but never of another type or outside its range.
  param($Section, [string]$Name, [type[]]$Type, [object[]]$Allowed)

  $value = Get-OptionalProperty -Object $Section -Name $Name
  if ($null -eq $value) { return }
  if ($value.GetType() -notin $Type -or ($Allowed -and $value -notin $Allowed)) { throw "WUfB catalog value is not allowed: $Name = '$value'" }
}

function Add-WufbMissingProperty {
  param($Object, [string[]]$Name)
  foreach ($item in $Name) {
    if (-not $Object.PSObject.Properties[$item]) { $Object | Add-Member -NotePropertyName $item -NotePropertyValue $null }
  }
}

function Get-WufbSection {
  param($Catalog, [string]$Name, [switch]$Required)
  $section = Get-OptionalProperty -Object $Catalog -Name $Name
  if ($null -eq $section -and $Required) { throw "WUfB catalog section is missing: $Name" }
  if ($null -ne $section -and $section -isnot [System.Management.Automation.PSCustomObject]) { throw "WUfB catalog section is not an object: $Name" }
  return $section
}

function Assert-WufbUpdateSource {
  param($Catalog)
  $source = Get-OptionalProperty -Object $Catalog -Name 'UpdateSource'
  if ($source -isnot [string] -or $source -notin @('WUfB', 'WSUS')) { throw "WUfB catalog value is not allowed: UpdateSource = '$source' (expected WUfB or WSUS)" }
  if ($source -ne 'WSUS') { return }
  $wsus = Get-WufbSection -Catalog $Catalog -Name 'WSUS' -Required
  Add-WufbMissingProperty -Object $wsus -Name 'WUServer', 'WUStatusServer'
  foreach ($name in @('WUServer', 'WUStatusServer')) {
    $server = Get-OptionalProperty -Object $wsus -Name $name
    if ($server -isnot [string] -or [string]::IsNullOrWhiteSpace($server)) { throw "UpdateSource=WSUS but WSUS.$name is empty." }
  }
}

function Assert-WufbTargetRelease {
  param($Catalog)
  $release = Get-WufbSection -Catalog $Catalog -Name 'TargetRelease' -Required
  Add-WufbMissingProperty -Object $release -Name 'Enable', 'ProductVersion', 'TargetReleaseVersionInfo'
  Assert-WufbSetting -Section $release -Name 'Enable' -Type ([bool])
  if ($release.Enable -and ([string]::IsNullOrWhiteSpace([string]$release.ProductVersion) -or [string]::IsNullOrWhiteSpace([string]$release.TargetReleaseVersionInfo))) {
    throw 'TargetRelease enabled but ProductVersion/TargetReleaseVersionInfo is missing.'
  }
}

function Assert-WufbOptionalSection {
  param($Catalog)
  Add-WufbMissingProperty -Object $Catalog -Name 'DeliveryOptimization', 'ActiveHours', 'Proof'
  $optimization = Get-WufbSection -Catalog $Catalog -Name 'DeliveryOptimization'
  if ($optimization) {
    Add-WufbMissingProperty -Object $optimization -Name 'DownloadMode'
    Assert-WufbSetting -Section $optimization -Name 'DownloadMode' -Type ([int], [long]) -Allowed 0, 1, 2, 3, 99, 100
  }
  $hours = Get-WufbSection -Catalog $Catalog -Name 'ActiveHours'
  if (-not $hours) { return }
  Add-WufbMissingProperty -Object $hours -Name 'Enable', 'Start', 'End'
  Assert-WufbSetting -Section $hours -Name 'Enable' -Type ([bool])
  foreach ($name in @('Start', 'End')) { Assert-WufbSetting -Section $hours -Name $name -Type ([int], [long]) -Allowed (0..23) }
}

function Assert-WufbCatalog {
  # The whole catalog is checked before the first change.
  param([Parameter(Mandatory)]$Catalog)

  Add-WufbMissingProperty -Object $Catalog -Name 'UpdateSource'
  Assert-WufbUpdateSource -Catalog $Catalog
  $deferrals = Get-WufbSection -Catalog $Catalog -Name 'Deferrals' -Required
  Add-WufbMissingProperty -Object $deferrals -Name 'FeatureDays', 'QualityDays'
  Assert-WufbSetting -Section $deferrals -Name 'FeatureDays' -Type ([int], [long]) -Allowed (0..365)
  Assert-WufbSetting -Section $deferrals -Name 'QualityDays' -Type ([int], [long]) -Allowed (0..35)
  Assert-WufbTargetRelease -Catalog $Catalog
  Assert-WufbOptionalSection -Catalog $Catalog
}

function Get-OsEvidence {
  [CmdletBinding()]
  param()

  $osKey = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
  $osProps = Get-ItemProperty -Path $osKey -ErrorAction SilentlyContinue

  return @{
    Product        = Get-OptionalProperty -Object $osProps -Name 'ProductName'
    DisplayVersion = Get-OptionalProperty -Object $osProps -Name 'DisplayVersion'
    Build          = Get-OptionalProperty -Object $osProps -Name 'CurrentBuild'
    UBR            = Get-OptionalProperty -Object $osProps -Name 'UBR'
  }
}

function Get-SafeProofPath {
  [CmdletBinding()]
  param([string]$Candidate)

  $fallback = Join-Path (Get-WufbTrustedDataRoot) 'WUfB-Proofing\proof.json'
  return Resolve-OperatorControlledOutputPath -DefaultPath $fallback -ConfiguredPath $Candidate `
    -SettingName 'Proof.OutFile' -InputKind catalog
}

function Get-FirstErrorNote {
  [CmdletBinding()]
  param([Parameter(Mandatory)]$ErrorRecord)

  $msg = $ErrorRecord.Exception.Message
  $line = $null
  try { $line = $ErrorRecord.InvocationInfo.ScriptLineNumber } catch { $line = $null }

  if ($line) { return ("Unhandled error: {0} (Line {1})" -f $msg, $line) }
  return ("Unhandled error: {0}" -f $msg)
}
