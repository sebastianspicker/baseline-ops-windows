#requires -version 5.1
<#
.SYNOPSIS
  Capability-private Defender preferences of script 44: read, judge, change and read back.
.DESCRIPTION
  One entry per preference. Each change is confirmed on its own, read back and recorded with the previous value.
#>

function Convert-CfaStateToToken {
  param([AllowNull()]$Value)
  $tokens = @{ '0' = 'Disabled'; '1' = 'Enabled'; '2' = 'AuditMode'; '3' = 'BlockDiskModificationOnly'; '4' = 'AuditDiskModificationOnly' }
  $text = [string]$Value
  if ($tokens.ContainsKey($text)) { return $tokens[$text] }
  return $text
}

function Convert-NpStateToToken {
  param([AllowNull()]$Value)
  $tokens = @{ '0' = 'Disabled'; '1' = 'Enabled'; '2' = 'AuditMode' }
  $text = [string]$Value
  if ($tokens.ContainsKey($text)) { return $tokens[$text] }
  return $text
}

function Get-Capability44State {
  param([string]$Phase)
  $preference = Get-MpPreference -ErrorAction Stop
  if ($null -eq $preference) { throw 'Get-MpPreference returned nothing.' }
  return [pscustomobject]@{
    PSTypeName             = 'Defender.State'
    Phase                  = $Phase
    ControlledFolderAccess = Convert-CfaStateToToken (Get-OptionalProperty -Object $preference -Name 'EnableControlledFolderAccess')
    NetworkProtection      = Convert-NpStateToToken (Get-OptionalProperty -Object $preference -Name 'EnableNetworkProtection')
    AllowNPOnWinServer     = Get-OptionalProperty -Object $preference -Name 'AllowNetworkProtectionOnWinServer'
    AllowNPDownLevel       = Get-OptionalProperty -Object $preference -Name 'AllowNetworkProtectionDownLevel'
    AllowDatagramOnServer  = Get-OptionalProperty -Object $preference -Name 'AllowDatagramProcessingOnWinServer'
  }
}

function Get-Capability44AfterState {
  param([hashtable]$RunState)
  try { return (Get-Capability44State -Phase 'After') }
  catch {
    $RunState.failed = $true
    Add-Finding -FindingList $RunState.findingList -Code 'DEF-ReadFailed' -Severity 'High' -Message "The Defender preferences could not be read back: $($_.Exception.Message)"
    return $null
  }
}

function New-Capability44Preference {
  param([string]$Name, [string]$Property, $Desired, [string]$Code, [string]$Severity)
  return [pscustomobject]@{ Name = $Name; Property = $Property; Desired = $Desired; Code = $Code; Severity = $Severity }
}

# The server prerequisites apply to servers only; a value this Windows does not report is left alone.
function Get-Capability44ServerPreference {
  param([hashtable]$RunState)
  if (-not $RunState.isServer) { return }
  $before = $RunState.before
  if ($RunState.ApplyNetworkProtectionServerPrereqs) {
    New-Capability44Preference -Name 'AllowNetworkProtectionOnWinServer' -Property 'AllowNPOnWinServer' -Desired $true -Code 'DEF-NP-ServerPrereq-Missing' -Severity 'High'
    if ($null -ne $before.AllowNPDownLevel) {
      New-Capability44Preference -Name 'AllowNetworkProtectionDownLevel' -Property 'AllowNPDownLevel' -Desired $true -Code 'DEF-NP-DownLevelPrereq-Missing' -Severity 'High'
    }
  }
  if ($RunState.DisableDatagramProcessingOnWinServer -and $null -ne $before.AllowDatagramOnServer) {
    New-Capability44Preference -Name 'AllowDatagramProcessingOnWinServer' -Property 'AllowDatagramOnServer' -Desired $false -Code 'DEF-NP-DatagramProcessing-NotRecommended' -Severity 'Medium'
  }
}

# On a server, EnableNetworkProtection alone has no effect.
function Add-Capability44ServerNote {
  param([hashtable]$RunState)
  if (-not $RunState.isServer -or $RunState.ApplyNetworkProtectionServerPrereqs) { return }
  if ($RunState.EnableNetworkProtection -eq 'Disabled' -or $RunState.before.AllowNPOnWinServer -eq $true) { return }
  Add-Finding -FindingList $RunState.findingList -Code 'DEF-NP-ServerPrereq-Missing' -Severity 'High' `
    -Message 'Network Protection does nothing on Windows Server until AllowNetworkProtectionOnWinServer is true. Use -ApplyNetworkProtectionServerPrereqs to set it.'
}

function Get-Capability44Preference {
  param([hashtable]$RunState)
  New-Capability44Preference -Name 'EnableControlledFolderAccess' -Property 'ControlledFolderAccess' -Desired $RunState.EnableControlledFolderAccess -Code 'DEF-CFA-NotDesired' -Severity 'Medium'
  New-Capability44Preference -Name 'EnableNetworkProtection' -Property 'NetworkProtection' -Desired $RunState.EnableNetworkProtection -Code 'DEF-NP-NotDesired' -Severity 'Medium'
  Get-Capability44ServerPreference -RunState $RunState
}

function Test-Capability44Desired {
  param($State, $Preference)
  $value = $State.($Preference.Property)
  return ($null -ne $value -and $value -eq $Preference.Desired)
}

function Add-Capability44DriftFinding {
  param([hashtable]$RunState, $Preference)
  if (Test-Capability44Desired -State $RunState.before -Preference $Preference) { return }
  $current = $RunState.before.($Preference.Property)
  Add-Finding -FindingList $RunState.findingList -Code $Preference.Code -Severity $Preference.Severity `
    -Message ("{0} is '{1}', desired '{2}'." -f $Preference.Name, $current, $Preference.Desired) `
    -Extra @{ Current = $current; Desired = $Preference.Desired; Preference = $Preference.Name }
}

# The old values are written next to the evidence before the first change, so a failure midway leaves a record.
function Save-Capability44PreviousValue {
  param([hashtable]$RunState)
  if ($RunState.previousValues.Count) { return }
  $RunState.previousValues = @($RunState.preferences | ForEach-Object { [pscustomobject]@{ Name = $_.Name; Previous = $RunState.before.($_.Property) } })
  $evidence = @($RunState.ExportPath, $OutputPath) | Where-Object { $_ } | Select-Object -First 1
  if (-not $evidence) { return }
  $file = '{0}.previous-values-{1:yyyyMMdd-HHmmss}.json' -f $evidence, (Get-Date)
  try { Save-Json -InputObject $RunState.previousValues -Path $file }
  catch { Add-Finding -FindingList $RunState.findingList -Code 'DEF-PreviousValuesNotSaved' -Severity 'Low' -Message "The previous values are only in this result: $($_.Exception.Message)" }
}

function Set-Capability44Resolved {
  param([hashtable]$RunState, [string]$Name)
  foreach ($finding in @($RunState.findingList)) {
    if ($finding.PSObject.Properties['Preference'] -and $finding.Preference -eq $Name) { $finding | Add-Member -NotePropertyName Resolved -NotePropertyValue $true -Force }
  }
}

function Set-Capability44Value {
  param([hashtable]$RunState, $Preference)
  $previous = $RunState.before.($Preference.Property)
  $action = "Set $($Preference.Name)=$($Preference.Desired), was $previous"
  if (-not $RunState.entry.ShouldProcess('Defender preferences', $action)) { return }
  Save-Capability44PreviousValue -RunState $RunState
  $arguments = @{ $Preference.Name = $Preference.Desired; ErrorAction = 'Stop' }
  # Tamper protection or policy can ignore the call without an error, so only the value read back counts.
  $problem = 'The value read back differs (policy or tamper protection can override it).'
  try { Set-MpPreference @arguments } catch { $problem = $_.Exception.Message }
  $done = $false
  try { $done = Test-Capability44Desired -State (Get-Capability44State -Phase 'After') -Preference $Preference } catch { $problem = $_.Exception.Message }
  if (-not $done) {
    $RunState.failed = $true
    Add-Finding -FindingList $RunState.findingList -Code 'DEF-SetFailed' -Severity 'High' -Message "$($Preference.Name) could not be set to $($Preference.Desired). $problem"
    return
  }
  $RunState.changes.Add(("{0}: {1} -> {2}" -f $Preference.Name, $previous, $Preference.Desired))
  Set-Capability44Resolved -RunState $RunState -Name $Preference.Name
}

function Invoke-Capability44Remediation {
  param([hashtable]$RunState)
  foreach ($preference in $RunState.preferences) {
    if (-not (Test-Capability44Desired -State $RunState.before -Preference $preference)) { Set-Capability44Value -RunState $RunState -Preference $preference }
  }
}
