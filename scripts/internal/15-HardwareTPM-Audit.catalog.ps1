#requires -version 5.1
<#
.SYNOPSIS
  Provides private hardware compliance audit phases.
.DESCRIPTION
  Keeps hardware observations, policy decisions, proof output, and failure classification local to the hardware capability.
#>

function Add-ListItem {
  param([Parameter(Mandatory = $true)][ref]$List, [Parameter(Mandatory = $true)][string]$Text)
  if ($Text) {
    [void]$List.Value.Add($Text)
  }
}

function Get-DefaultCatalog {
  param([string]$DefaultOutFile)
  # Always available defaults (no JSON dependency).
  return (New-Object PSObject -Property @{
      TPM = (New-Object PSObject -Property @{
          MinVersion = '2.0'
          OwnerRequired = $true
          PCRsRequired = @(7)
          AllowFirmware = $false
          BitLockerRequired = $true
          SecureBootRequired = $true
          FirmwareCheckRequested = $false
        })
      Proof = (New-Object PSObject -Property @{
          OutFile = $DefaultOutFile
        })
    })
}

function Get-HardwareCatalogSection {
  param($Catalog, [string]$Name)
  $property = $Catalog.PSObject.Properties[$Name]
  if (-not $property -or $null -eq $property.Value) { return $null }
  if ($property.Value -isnot [System.Management.Automation.PSCustomObject]) { throw "Hardware catalog cannot be used: $Name must be an object." }
  return $property.Value
}

function Assert-HardwareMinVersion {
  param($Value)
  if ($Value -isnot [string] -or $Value -notmatch '^\d+\.\d+$') { throw 'Hardware catalog cannot be used: TPM.MinVersion must be a version such as "2.0".' }
}

function Assert-HardwareCatalogValue {
  param([string]$Name, $Value)
  if ($Name -eq 'MinVersion') {
    Assert-HardwareMinVersion -Value $Value
  }
  elseif ($Name -eq 'PCRsRequired') {
    if (@($Value | Where-Object { $_ -isnot [int] -and $_ -isnot [long] }).Count -gt 0) { throw 'Hardware catalog cannot be used: TPM.PCRsRequired must be a list of numbers.' }
  }
  elseif ($Value -isnot [bool]) { throw "Hardware catalog cannot be used: TPM.$Name must be true or false." }
}

function Merge-HardwareTpmSection {
  param($Tpm, [Parameter(Mandatory = $true)]$Defaults)

  foreach ($name in 'MinVersion', 'OwnerRequired', 'PCRsRequired', 'AllowFirmware', 'BitLockerRequired', 'SecureBootRequired') {
    $property = if ($Tpm) { $Tpm.PSObject.Properties[$name] }
    if (-not $property -or $null -eq $property.Value) { continue }
    Assert-HardwareCatalogValue -Name $name -Value $property.Value
    $Defaults.TPM.$name = $property.Value
    if ($name -eq 'AllowFirmware') { $Defaults.TPM.FirmwareCheckRequested = $true }
  }
}

function Merge-CatalogWithDefaults {
  param([Parameter(Mandatory = $true)]$Catalog, [Parameter(Mandatory = $true)]$Defaults)

  Merge-HardwareTpmSection -Tpm (Get-HardwareCatalogSection -Catalog $Catalog -Name 'TPM') -Defaults $Defaults
  $proof = Get-HardwareCatalogSection -Catalog $Catalog -Name 'Proof'
  if ($proof -and $proof.PSObject.Properties['OutFile'] -and $proof.OutFile) { $Defaults.Proof.OutFile = $proof.OutFile }
  return $Defaults
}

function Load-Catalog {
  param([string]$CatalogPath, [string]$ConfigPath, [string]$DefaultOutFile)

  $defaults = Get-DefaultCatalog -DefaultOutFile $DefaultOutFile
  # An explicit catalog wins over Hardware.CatalogPath of the configuration file, which must be on a local drive.
  if ($CatalogPath) { $catalog = Read-RequiredJsonFile -Path $CatalogPath -Label 'Hardware catalog' }
  else { $catalog = Read-ConfiguredCatalog -ConfigPath $ConfigPath -Section 'Hardware' }
  if ($null -eq $catalog) { return $defaults }
  return (Merge-CatalogWithDefaults -Catalog $catalog -Defaults $defaults)
}

function Test-TpmMinVersion {
  param([Parameter(Mandatory = $true)][string]$SpecVersion, [Parameter(Mandatory = $true)][string]$MinVersion)
  # SpecVersion may contain multiple values like "2.0,1.2".
  return ($SpecVersion -match "(^|,)\s*$([regex]::Escape($MinVersion))(\s*|,|$)")
}

function Get-TpmMethodAnswer {
  param($Result, [Parameter(Mandatory = $true)][string]$PropertyName)
  if (-not $Result) { return $null }
  # A method that reports an error code has not answered the question.
  if ($Result.PSObject.Properties['ReturnValue'] -and $Result.ReturnValue -ne 0) { return $null }
  $property = $Result.PSObject.Properties[$PropertyName]
  if (-not $property -or $null -eq $property.Value) { return $null }
  return [bool]$property.Value
}

function Invoke-TpmBoolMethod {
  param(
    [Parameter(Mandatory = $true)]$Tpm,
    [Parameter(Mandatory = $true)][string]$MethodName,
    [Parameter(Mandatory = $true)][string]$ReturnPropertyName
  )
  try {
    $r = Invoke-CimMethod -InputObject $Tpm -MethodName $MethodName -ErrorAction Stop
    return (Get-TpmMethodAnswer -Result $r -PropertyName $ReturnPropertyName)
  }
  catch {
    return $null
  }
}

function Get-CimPropValue {
  param([Parameter(Mandatory = $true)]$Object, [Parameter(Mandatory = $true)][string]$Name)
  if ($null -eq $Object) {
    return $null
  }
  if ($null -ne $Object.PSObject.Properties[$Name]) {
    return $Object.$Name
  }
  return $null
}
