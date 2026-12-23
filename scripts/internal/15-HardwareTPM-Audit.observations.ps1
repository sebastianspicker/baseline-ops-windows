#requires -version 5.1
<#
.SYNOPSIS
  Provides private hardware compliance audit phases.
.DESCRIPTION
  Keeps hardware observations, policy decisions, proof output, and failure classification local to the hardware capability.
#>

function Read-HardwareTpm {
  param($RunState)
  $tpm = $null
  try {
    $tpm = Get-CimInstance -Namespace "Root\CIMv2\Security\MicrosoftTpm" -ClassName "Win32_Tpm" -ErrorAction Stop
  }
  catch {
    Add-ListItem -List ([ref]$RunState.notes) -Text ("TPM query failed: " + $_.Exception.Message)
  }

  $RunState.proof.Results.TPM = [ordered]@{
    Present = [bool]$tpm
    SpecVersion = $null
    Manufacturer = $null
    IsOwned = $null
    Enabled = $null
    Activated = $null
    Ready = $null
    FirmwareHint = $null
    PCRBanks = $null
  }

  if (-not $tpm) {
    $RunState.ok = $false
    $RunState.fatalComplianceFailure = $true
    Add-ListItem -List ([ref]$RunState.drifts) -Text "TPM not present or not accessible"
  }
  else {
    $RunState.proof.Results.TPM.SpecVersion = [string](Get-CimPropValue -Object $tpm -Name 'SpecVersion')
    $RunState.proof.Results.TPM.Manufacturer = Get-CimPropValue -Object $tpm -Name 'ManufacturerID'
    $RunState.proof.Results.TPM.PCRBanks = Get-CimPropValue -Object $tpm -Name 'PCRBanks'
    $RunState.proof.Results.TPM.FirmwareHint = $(if ($null -ne $tpm.PSObject.Properties['IsFirmware']) {
        [bool]$tpm.IsFirmware
      }
      else {
        $null
      })

    $RunState.proof.Results.TPM.IsOwned = Invoke-TpmBoolMethod -Tpm $tpm -MethodName "IsOwned"     -ReturnPropertyName "IsOwned"
    $RunState.proof.Results.TPM.Enabled = Invoke-TpmBoolMethod -Tpm $tpm -MethodName "IsEnabled"   -ReturnPropertyName "IsEnabled"
    $RunState.proof.Results.TPM.Activated = Invoke-TpmBoolMethod -Tpm $tpm -MethodName "IsActivated" -ReturnPropertyName "IsActivated"
    $RunState.proof.Results.TPM.Ready = Invoke-TpmBoolMethod -Tpm $tpm -MethodName "IsReady"     -ReturnPropertyName "IsReady"

    Test-HardwareTpmPolicy -RunState $RunState
  }


}

function Test-HardwareTpmPolicy {
  param($RunState)
  Test-HardwareTpmVersion -RunState $RunState

  if ($RunState.cat.TPM.OwnerRequired) {
    Test-HardwareTpmState -RunState $RunState -Value $RunState.proof.Results.TPM.IsOwned -Drift 'TPM not owned' -Name 'ownership'
  }

  Test-HardwareTpmReadiness -RunState $RunState
  Test-HardwareTpmFirmware -RunState $RunState

  if ($RunState.cat.TPM.PCRsRequired) {
    Add-ListItem -List ([ref]$RunState.notes) -Text "PCR compliance not implemented: PCRBanks (if available) reports hash banks, not PCR indices."
  }
}

function Add-HardwareDrift {
  param($RunState, [string]$Text)
  $RunState.ok = $false
  Add-ListItem -List ([ref]$RunState.drifts) -Text $Text
}

function Test-HardwareTpmState {
  param($RunState, $Value, [string]$Drift, [string]$Name)
  if ($null -eq $Value) { Add-HardwareDrift -RunState $RunState -Text "TPM $Name state could not be read" }
  elseif (-not $Value) { Add-HardwareDrift -RunState $RunState -Text $Drift }
}

function Test-HardwareTpmFirmware {
  param($RunState)
  if ($RunState.cat.TPM.AllowFirmware) { return }
  $hint = $RunState.proof.Results.TPM.FirmwareHint
  if ($hint) { Add-HardwareDrift -RunState $RunState -Text 'Firmware TPM found; HW TPM required by catalog' }
  if ($null -ne $hint) { return }
  $text = 'TPM type (firmware or hardware) could not be checked: Windows does not report it'
  # Only a catalog that asks for this turns it into a finding: no current Windows reports the value.
  if ($RunState.cat.TPM.FirmwareCheckRequested) { Add-HardwareDrift -RunState $RunState -Text $text }
  else { Add-ListItem -List ([ref]$RunState.notes) -Text $text }
}

function Test-HardwareTpmReadiness {
  param($RunState)
  $tpm = $RunState.proof.Results.TPM
  Test-HardwareTpmState -RunState $RunState -Value $tpm.Enabled -Drift 'TPM not enabled' -Name 'enabled'
  Test-HardwareTpmState -RunState $RunState -Value $tpm.Activated -Drift 'TPM not activated' -Name 'activated'
  Test-HardwareTpmState -RunState $RunState -Value $tpm.Ready -Drift 'TPM not ready' -Name 'ready'
}

function Read-HardwareSecureBoot {
  param($RunState)
  $sb = $null
  try {
    $sb = [bool](Confirm-SecureBootUEFI -ErrorAction Stop)
  }
  catch {
    Add-ListItem -List ([ref]$RunState.notes) -Text ("Confirm-SecureBootUEFI failed: " + $_.Exception.Message)
  }
  $RunState.proof.Results.SecureBoot = $sb

  if ($RunState.cat.TPM.SecureBootRequired -and -not $sb) {
    $text = if ($null -eq $sb) { 'Secure Boot state could not be checked' } else { 'Secure Boot not enabled' }
    Add-HardwareDrift -RunState $RunState -Text $text
  }
}

function ConvertTo-HardwareVolume {
  param($Volume, [string[]]$Property)
  $record = [ordered]@{}
  foreach ($name in $Property) { $record[$name] = $Volume.$name }
  return [pscustomobject]$record
}

function Read-HardwareBitLocker {
  param($RunState)
  $volumes = @()
  $queried = $false
  try {
    $volumes = @(Get-BitLockerVolume -ErrorAction Stop)
    $queried = $true
  }
  catch {
    Add-ListItem -List ([ref]$RunState.notes) -Text ("Get-BitLockerVolume failed: " + $_.Exception.Message)
  }

  $fields = 'MountPoint', 'ProtectionStatus', 'VolumeStatus', 'EncryptionPercentage', 'EncryptionMethod'
  $os = @($volumes | Where-Object { $_.VolumeType -eq 'OperatingSystem' }) | Select-Object -First 1
  # ProtectionStatus is an enum: On = 1.
  $protected = [bool]($os -and "$($os.ProtectionStatus)" -in 'On', '1')
  $RunState.proof.Results.BitLocker = @($volumes | ForEach-Object { ConvertTo-HardwareVolume -Volume $_ -Property (@('VolumeType') + $fields) })
  $RunState.proof.Results.BitLockerOsProtected = $protected
  $RunState.proof.Results.BitLockerOsVolume = if ($os) { ConvertTo-HardwareVolume -Volume $os -Property $fields }

  if ($RunState.cat.TPM.BitLockerRequired -and -not $protected) {
    Add-HardwareBitLockerDrift -RunState $RunState -OsVolume $os -Queried $queried
  }
}

function Add-HardwareBitLockerDrift {
  param($RunState, $OsVolume, [bool]$Queried)
  $text = if ($Queried -and $OsVolume) { 'BitLocker not active on OS volume' } else { 'BitLocker state of the OS volume could not be checked' }
  Add-HardwareDrift -RunState $RunState -Text $text
  if ($OsVolume) {
    Add-ListItem -List ([ref]$RunState.notes) -Text ("BitLocker OS diagnostics: VolumeStatus={0}, EncryptionPercentage={1}, ProtectionStatus={2}" -f $OsVolume.VolumeStatus, $OsVolume.EncryptionPercentage, $OsVolume.ProtectionStatus)
  }
}

function Read-HardwareBios {
  param($RunState)
  try {
    $bios = Get-CimInstance -ClassName Win32_BIOS -ErrorAction Stop
    $RunState.proof.Results.BIOS = [ordered]@{
      SerialNumber = $bios.SerialNumber
      SMBIOSBIOSVersion = $bios.SMBIOSBIOSVersion
      Manufacturer = $bios.Manufacturer
      Name = $bios.Name
      ReleaseDate = $bios.ReleaseDate
    }
  }
  catch {
    Add-ListItem -List ([ref]$RunState.notes) -Text ("BIOS query failed: " + $_.Exception.Message)
    $RunState.proof.Results.BIOS = $null
  }


}

function Test-HardwareTpmVersion {
  param($RunState)
  if ($RunState.cat.TPM.MinVersion -and -not $RunState.proof.Results.TPM.SpecVersion) {
    Add-HardwareDrift -RunState $RunState -Text 'TPM SpecVersion could not be read'
  }
  elseif ($RunState.cat.TPM.MinVersion) {
    if (-not (Test-TpmMinVersion -SpecVersion $RunState.proof.Results.TPM.SpecVersion -MinVersion ([string]$RunState.cat.TPM.MinVersion))) {
      $RunState.ok = $false
      Add-ListItem -List ([ref]$RunState.drifts) -Text ("TPM SpecVersion '{0}' does not satisfy MinVersion '{1}'" -f $RunState.proof.Results.TPM.SpecVersion, [string]$RunState.cat.TPM.MinVersion)
    }
  }

}
