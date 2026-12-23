<#
.SYNOPSIS
Reads, judges and changes the SMB encryption settings.

.DESCRIPTION
Every change asks first, names the old and the new value and is read back. A change counts only when the
readback shows it.
#>

function Resolve-SmbShares {
  param([string[]]$Names)

  $resolved = [System.Collections.Generic.List[object]]::new()
  foreach ($name in @($Names | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })) {
    # A wildcard would turn a change of named shares into a change of many.
    if ($name -match '[*?\[\]]') { throw "Share names must not contain wildcard characters: '$name'." }
    try {
      $resolved.Add((Get-SmbShare -Name $name -ErrorAction Stop))
    } catch {
      throw ('Share not found or not readable: ''{0}''. {1}' -f $name, $_.Exception.Message)
    }
  }
  return $resolved.ToArray()
}

function Get-SmbConfigurationObject {
  param([ValidateSet('Server','Client','Share')][string]$Kind, [string]$ShareName)

  $source = switch ($Kind) {
    'Server' { Get-SmbServerConfiguration -ErrorAction Stop }
    'Client' { Get-SmbClientConfiguration -ErrorAction Stop }
    'Share' { Get-SmbShare -Name $ShareName -ErrorAction Stop }
  }
  if ($null -eq $source) { throw "The SMB $($Kind.ToLowerInvariant()) settings could not be read." }
  return $source
}

function Set-SmbFlag {
  param([ValidateSet('Server','Client','Share')][string]$Kind, [string]$Property, [string]$ShareName, [bool]$Force)

  $parameters = @{ $Property = $true; Confirm = $false; ErrorAction = 'Stop' }
  if ($Force) { $parameters.Force = $true }
  switch ($Kind) {
    'Server' { Set-SmbServerConfiguration @parameters }
    'Client' { Set-SmbClientConfiguration @parameters }
    'Share' { Set-SmbShare -Name $ShareName @parameters }
  }
}

function Set-SmbFlagWhenDifferent {
  [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
  param(
    [Parameter(Mandatory)][ValidateSet('Server','Client','Share')][string]$Kind,
    [Parameter(Mandatory)][string]$Property,
    [string]$ShareName,
    [bool]$Force
  )

  $current = Get-OptionalProperty -Object (Get-SmbConfigurationObject -Kind $Kind -ShareName $ShareName) -Name $Property
  if ($current -eq $true) { return $false }
  $target = if ($ShareName) { $ShareName } else { $env:COMPUTERNAME }
  if (-not $PSCmdlet.ShouldProcess($target, "Change SMB $($Kind.ToLowerInvariant()) $Property from $current to True")) { return $false }
  Set-SmbFlag -Kind $Kind -Property $Property -ShareName $ShareName -Force $Force
  $after = Get-OptionalProperty -Object (Get-SmbConfigurationObject -Kind $Kind -ShareName $ShareName) -Name $Property
  if ($after -ne $true) { throw "The change did not take effect: $Property of $target is still $after." }
  return $true
}

# Remediate raises only the drift its scope targets, so a declined or failed change stays an open finding.
function Test-SmbEncryptDataFindingTargeted {
  param($ServerConfig, [string]$Mode, [string]$Scope)
  return [bool](-not $ServerConfig.EncryptData -and ($Mode -ne 'Remediate' -or $Scope -eq 'ServerGlobal'))
}

function Test-SmbRejectUnencryptedFindingTargeted {
  param($ServerConfig, [bool]$Supported, [string]$Mode, [bool]$Enabled)
  return [bool]($Supported -and -not $ServerConfig.RejectUnencryptedAccess -and ($Mode -ne 'Remediate' -or $Enabled))
}

function Invoke-SmbEncryptionAudit {
  param([hashtable]$RunState)

  if (Test-SmbEncryptDataFindingTargeted -ServerConfig $RunState.serverCfgBefore -Mode $RunState.Mode -Scope $RunState.RemediationScope) {
    Add-Finding -FindingList $script:Findings -Code 'SMB-Encryption-Disabled' -Severity 'Medium' -Message 'Server-wide SMB encryption is disabled.'
  }
  if (Test-SmbRejectUnencryptedFindingTargeted -ServerConfig $RunState.serverCfgBefore -Supported ([bool]$RunState.hasRejectUnencryptedAccess) -Mode $RunState.Mode -Enabled ([bool]$RunState.EnableRejectUnencryptedAccess)) {
    Add-Finding -FindingList $script:Findings -Code 'SMB-RejectUnencrypted-Disabled' -Severity 'Low' -Message 'SMB server RejectUnencryptedAccess is disabled.'
  }
  if ($RunState.ApplyClientRequireEncryption -and -not $RunState.clientCfgBefore.RequireEncryption) {
    Add-Finding -FindingList $script:Findings -Code 'SMB-ClientEncryption-NotRequired' -Severity 'Low' -Message 'The SMB client does not require encryption for outbound connections.'
  }
  foreach ($share in $RunState.sharesBefore) {
    if (-not $share.EncryptData) {
      Add-Finding -FindingList $script:Findings -Code 'SMB-Share-NotEncrypted' -Severity 'Low' -Message "Share '$($share.Name)' encryption is disabled." -Extra @{ Share = $share.Name }
    }
  }
}

# Remediate only: a drift finding whose setting this run changed is resolved.
function Set-SmbEncryptionResolvedFindings {
  param([hashtable]$RunState)

  foreach ($finding in @($script:Findings)) {
    $fixed = switch ([string]$finding.Code) {
      'SMB-Encryption-Disabled'          { [bool]$RunState.changes.ServerEncryptDataChanged }
      'SMB-RejectUnencrypted-Disabled'   { [bool]$RunState.changes.ServerRejectUnencryptedAccessChanged }
      'SMB-ClientEncryption-NotRequired' { [bool]$RunState.changes.ClientRequireEncryptionChanged }
      'SMB-Share-NotEncrypted'           { @($RunState.changes.SharesChanged) -contains $finding.Share }
      default                            { $false }
    }
    if ($fixed) { $finding | Add-Member -NotePropertyName Resolved -NotePropertyValue $true -Force }
  }
}

function Set-SmbSharesEncrypted {
  param([hashtable]$RunState)

  foreach ($share in $RunState.sharesBefore) {
    $did = Set-SmbFlagWhenDifferent -Kind Share -Property 'EncryptData' -ShareName $share.Name -Force ([bool]$RunState.Force)
    if ($did) { $RunState.changes.SharesChanged.Add($share.Name) }
  }
}

function Invoke-SmbEncryptionRemediation {
  param([hashtable]$RunState)

  $force = [bool]$RunState.Force
  if ($RunState.RemediationScope -eq 'ServerGlobal') {
    $RunState.changes.ServerEncryptDataChanged = Set-SmbFlagWhenDifferent -Kind Server -Property 'EncryptData' -Force $force
  } else {
    Set-SmbSharesEncrypted -RunState $RunState
  }
  if ($RunState.EnableRejectUnencryptedAccess) {
    $RunState.changes.ServerRejectUnencryptedAccessChanged = Set-SmbFlagWhenDifferent -Kind Server -Property 'RejectUnencryptedAccess' -Force $force
  }
  if ($RunState.RemediationScope -eq 'ServerGlobal') { Set-SmbSharesEncrypted -RunState $RunState }
  if ($RunState.ApplyClientRequireEncryption) {
    $RunState.changes.ClientRequireEncryptionChanged = Set-SmbFlagWhenDifferent -Kind Client -Property 'RequireEncryption' -Force $force
  }
}
