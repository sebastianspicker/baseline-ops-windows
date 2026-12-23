<#
.SYNOPSIS
Private data collection for the client security baseline report.

.DESCRIPTION
Reads registry, DeviceGuard and firewall state into report rows for capability 42. Every row of a section has
the same columns, also when its source failed.
#>

function Get-BaselineDwordSet {
  # Windows ignores a wrongly typed policy value, so only a DWORD counts.
  param([string]$Path, [string[]]$Name)

  # An unreadable key must not look like one without values.
  if (-not (Test-RegKeyReadable -Path $Path)) {
    Add-Finding -FindingList $script:Findings -Code 'BASELINE-RegistryUnreadable' -Severity 'Medium' -Message "The registry key '$Path' could not be read, so its values were not checked."
  }
  $values = @{}
  foreach ($item in $Name) { $values[$item] = Get-RegDwordOrNull -Path $Path -Name $item }
  return $values
}

function Set-BaselinePolicyValue {
  # Group Policy wins over the local value. Returns the text for the Interpretation column.
  param([hashtable]$Actual, [hashtable]$Policy)

  $names = @($Policy.Keys | Where-Object { $null -ne $Policy[$_] } | Sort-Object)
  foreach ($name in $names) { $Actual[$name] = $Policy[$name] }
  if ($names.Count -eq 0) { return $null }
  return ('From Group Policy: {0}.' -f ($names -join ', '))
}

function Add-BaselineDeviceGuardRows {
  param([object]$Rows, [object]$Reference)

  $names = 'EnableVirtualizationBasedSecurity', 'RequirePlatformSecurityFeatures', 'LsaCfgFlags'
  $actual = Get-BaselineDwordSet -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard' -Name $names[0..1]
  $actual += Get-BaselineDwordSet -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name $names[2]
  $policy = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeviceGuard'
  $policyValues = Get-BaselineDwordSet -Path $policy -Name $names
  $origin = Set-BaselinePolicyValue -Actual $actual -Policy $policyValues
  $data = Get-BaselineComparedData -Reference $Reference -Section 'CredentialGuard/VBS' -Actual $actual
  $data += @{ Section = 'CredentialGuard/VBS'; Source = 'Runtime'; Interpretation = $origin }
  Add-Row -List $Rows -Data $data

  # Credential Guard / VBS - policy intent
  $present = Test-RegKey -Path $policy
  $data = $policyValues
  $data += @{ Section = 'CredentialGuard/VBS'; Source = 'Policy'; Interpretation = $(if ($present) { 'Policy path present.' } else { 'Policy path not present.' }) }
  Add-Row -List $Rows -Data $data
}

function Add-BaselineCimRow {
  param([object]$Rows, [System.Collections.IDictionary]$Status)

  $data = @{ Section = 'DeviceGuardStatus(CIM)'; Source = 'CIM'; SecurityServicesConfigured = $null; SecurityServicesRunning = $null; VirtualizationBasedSecurityStatus = $null }
  $Status.Attempted = $true
  try {
    $guard = Get-CimInstance -ClassName Win32_DeviceGuard -Namespace 'root\Microsoft\Windows\DeviceGuard' -ErrorAction Stop
    if (-not $guard) { throw 'Win32_DeviceGuard returned nothing.' }
    foreach ($name in 'SecurityServicesConfigured', 'SecurityServicesRunning', 'VirtualizationBasedSecurityStatus') {
      $data[$name] = ConvertTo-ScalarString $guard.$name
    }
    $data.Interpretation = 'CIM query succeeded.'
    $Status.Succeeded = $true
  } catch {
    $data.Interpretation = 'CIM query failed: {0}' -f $_.Exception.Message
    $Status.Succeeded = $false
    $Status.Error = $_.Exception.Message
  }
  Add-Row -List $Rows -Data $data
}

function Add-BaselineRegistryRows {
  param([object]$Rows, [object]$Reference)

  # LSA protection (RunAsPPL)
  $actual = Get-BaselineDwordSet -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name 'RunAsPPL'
  $policyValues = Get-BaselineDwordSet -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' -Name 'RunAsPPL'
  $origin = Set-BaselinePolicyValue -Actual $actual -Policy $policyValues
  $data = Get-BaselineComparedData -Reference $Reference -Section 'LSAProtection(PPL)' -Actual $actual
  $data += @{ Section = 'LSAProtection(PPL)'; Source = 'Runtime'; Interpretation = $origin }
  Add-Row -List $Rows -Data $data

  # PowerShell logging (policy)
  $base = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell'
  $actual = Get-BaselineDwordSet -Path "$base\ScriptBlockLogging" -Name 'EnableScriptBlockLogging', 'EnableScriptBlockInvocationLogging'
  $actual += Get-BaselineDwordSet -Path "$base\ModuleLogging" -Name 'EnableModuleLogging'
  $actual += Get-BaselineDwordSet -Path "$base\Transcription" -Name 'EnableTranscripting'
  $data = Get-BaselineComparedData -Reference $Reference -Section 'PowerShellLogging(Policy)' -Actual $actual
  $data += @{
    Section = 'PowerShellLogging(Policy)'
    Source  = 'Policy'
    BaseKeyExists               = (Test-RegKey -Path $base)
    ScriptBlockLoggingKeyExists = (Test-RegKey -Path "$base\ScriptBlockLogging")
    ModuleLoggingKeyExists      = (Test-RegKey -Path "$base\ModuleLogging")
    TranscriptionKeyExists      = (Test-RegKey -Path "$base\Transcription")
    Interpretation              = $null
  }
  Add-Row -List $Rows -Data $data
}

function Add-BaselineFirewallRow {
  param([object]$Rows, [object]$Reference, [object]$FirewallProfile, [string]$Interpretation)

  $actual = @{ Enabled = $null; LogAllowed = $null; LogBlocked = $null }
  foreach ($name in @($actual.Keys)) { $actual[$name] = Get-OptionalProperty -Object $FirewallProfile -Name $name }
  $data = Get-BaselineComparedData -Reference $Reference -Section 'FirewallProfile' -Actual $actual
  $data += @{ Section = 'FirewallProfile'; Source = 'NetSecurity'; Interpretation = $Interpretation }
  foreach ($name in 'Name', 'LogFileName', 'LogMaxSizeKilobytes') { $data[$name] = Get-OptionalProperty -Object $FirewallProfile -Name $name }
  Add-Row -List $Rows -Data $data
}

function Add-BaselineFirewallRows {
  param([object]$Rows, [object]$Reference, [System.Collections.IDictionary]$Status)

  try {
    if (-not (Get-Command -Name Get-NetFirewallProfile -ErrorAction SilentlyContinue)) { throw 'Get-NetFirewallProfile not available.' }
    $Status.Attempted = $true
    # ActiveStore is the effective policy, including Group Policy.
    $profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop)
    if ($profiles.Count -eq 0) { throw 'Get-NetFirewallProfile returned no profile.' }
    foreach ($item in $profiles) { Add-BaselineFirewallRow -Rows $Rows -Reference $Reference -FirewallProfile $item }
    $Status.Succeeded = $true
  } catch {
    $Status.Succeeded = $false
    $Status.Error = $_.Exception.Message
    # Same columns as a read profile; without expected values nothing can count as a mismatch.
    Add-BaselineFirewallRow -Rows $Rows -Reference (Get-ReferenceDefaults) -FirewallProfile $null `
      -Interpretation ('Get-NetFirewallProfile failed: {0}' -f $_.Exception.Message)
  }
}

function Add-BaselineSourceFindings {
  param([System.Collections.IDictionary]$SourceStatus)

  foreach ($source in @(@('DeviceGuard', 'DeviceGuard status'), @('FirewallProfile', 'Firewall profile'))) {
    $status = $SourceStatus[$source[0]]
    if ($status.Succeeded -eq $false) {
      Add-Finding -FindingList $script:Findings -Code 'BASELINE-SourceFailed' -Severity 'Medium' `
        -Message ("{0} source failed, so it could not be checked: {1}" -f $source[1], $status.Error)
    }
  }
}
