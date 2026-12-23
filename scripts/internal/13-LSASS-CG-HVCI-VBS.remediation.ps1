#requires -version 5.1
<#
.SYNOPSIS
  Provides private credential protection audit phases.
.DESCRIPTION
  Preserves capability-local security policy, explicit confirmation, registry and runtime observations, and result serialization behavior.
#>

function Get-CredentialActionText {
  param([string]$Name, [int]$Value)
  $text = "Set $Name=$Value"
  $lockNames = 'RunAsPPL', 'RunAsPPLBoot', 'LsaCfgFlags', 'DeviceGuard Locked', 'HVCI Locked'
  if ($Name -notin $lockNames) { return $text }
  if ($Value -eq 1) { return "$text (UEFI lock: cannot be undone through the registry)" }
  if ($Value -eq 2) { return "$text (without UEFI lock)" }
  return $text
}

function Set-CredentialValue {
  # One registry change: confirmed, written, read back, with the previous value recorded.
  param($RunState, [string]$Path, [string]$Name, [int]$Value, [string]$Label)
  if (-not $Label) { $Label = $Name }
  if (-not $RunState.DecisionContext.ShouldProcess($Path, (Get-CredentialActionText -Name $Label -Value $Value))) {
    $RunState.result.Warnings += "Not changed (not confirmed or -WhatIf): $Label"
    return
  }
  $previous = Get-RegDwordOrNull -Path $Path -Name $Name
  $written = Set-RegDword -Path $Path -Name $Name -Value $Value -ErrorAction SilentlyContinue
  $now = Get-RegDwordOrNull -Path $Path -Name $Name
  if (-not $written -or $null -eq $now -or $now -ne $Value) {
    $RunState.writeFailed = $true
    Add-Finding -FindingList $script:Findings -Code 'CRED-WriteFailed' -Severity 'High' -Message "$Label could not be set to $Value."
    return
  }
  $was = if ($null -eq $previous) { 'not set' } else { "$previous" }
  $RunState.result.RemediationActions += ("Set {0}={1} (was {2})" -f $Label, $Value, $was)
  $RunState.result.PreviousValues += [pscustomobject]@{ Path = $Path; Name = $Name; Previous = $previous; New = $Value }
  $RunState.result.RebootRequired = $true
}

function Set-CredentialLsaProtection {
  param($RunState)
  Set-CredentialLsaValue -RunState $RunState -Name 'RunAsPPL' -Current $RunState.result.Lsa_RunAsPPL
  Set-CredentialLsaValue -RunState $RunState -Name 'RunAsPPLBoot' -Current $RunState.result.Lsa_RunAsPPLBoot
}

function Set-CredentialLsaValue {
  param($RunState, [string]$Name, $Current)
  $key = "Baseline_LsaPpl_$Name"
  $desired = [int]$RunState.cfg[$key]
  # 1 (UEFI lock) and 2 (no lock) both mean on. Only a value from the configuration file turns one into the other.
  if (-not $RunState.explicit.ContainsKey($key) -and $Current -in 1, 2) { return }
  if ([int]$Current -eq $desired) { return }
  if (-not $RunState.explicit.ContainsKey($key) -and [int]$RunState.result.OsBuildNumber -lt 22621) {
    $RunState.result.Warnings += "$Name not set: before build 22621 LSA protection needs the UEFI lock. Set $key = 1 in the configuration to accept it."
    return
  }
  Set-CredentialValue -RunState $RunState -Path $RunState.lsaKey -Name $Name -Value $desired
}

function Set-CredentialVbsEnable {
  param($RunState)
  $desired = [int]$RunState.cfg.Baseline_Vbs_EnableVbs
  if ([int]$RunState.result.Dg_EnableVbs -ne $desired) {
    Set-CredentialValue -RunState $RunState -Path $RunState.dgRoot -Name 'EnableVirtualizationBasedSecurity' -Value $desired
  }
}

function Set-CredentialPlatformSecurity {
  param($RunState)
  $desired = [int]$RunState.cfg.Baseline_Vbs_RequirePlatformSecurityFeatures
  if ([int]$RunState.result.Dg_RequirePlatformSec -ne $desired) {
    Set-CredentialValue -RunState $RunState -Path $RunState.dgRoot -Name 'RequirePlatformSecurityFeatures' -Value $desired
  }
}

function Set-CredentialVbsLock {
  param($RunState)
  $desired = [int]$RunState.cfg.Baseline_Vbs_Locked
  # An existing UEFI lock (1) is never downgraded.
  if ([int]$RunState.result.Dg_Locked -ne $desired -and $RunState.result.Dg_Locked -ne 1) {
    Set-CredentialValue -RunState $RunState -Path $RunState.dgRoot -Name 'Locked' -Value $desired -Label 'DeviceGuard Locked'
  }
}

function Set-CredentialGuardFlags {
  param($RunState)
  $desired = [int]$RunState.cfg.Baseline_CredentialGuard_LsaCfgFlags
  $explicit = $RunState.explicit.ContainsKey('Baseline_CredentialGuard_LsaCfgFlags')
  if (-not $explicit -and $RunState.result.Lsa_LsaCfgFlags -in 1, 2) { return }
  if ([int]$RunState.result.Lsa_LsaCfgFlags -ne $desired) {
    Set-CredentialValue -RunState $RunState -Path $RunState.lsaKey -Name 'LsaCfgFlags' -Value $desired
  }
}

function Set-CredentialHvciEnable {
  param($RunState)
  $desired = [int]$RunState.cfg.Baseline_Hvci_Enabled
  if ([int]$RunState.result.Hvci_Enabled -ne $desired) {
    Set-CredentialValue -RunState $RunState -Path $RunState.scHVCI -Name 'Enabled' -Value $desired -Label 'HVCI Enabled'
  }
}

function Set-CredentialHvciLock {
  param($RunState)
  $desired = [int]$RunState.cfg.Baseline_Hvci_Locked
  if ([int]$RunState.result.Hvci_Locked -ne $desired -and $RunState.result.Hvci_Locked -ne 1) {
    Set-CredentialValue -RunState $RunState -Path $RunState.scHVCI -Name 'Locked' -Value $desired -Label 'HVCI Locked'
  }
}

function Set-CredentialDriverBlocklist {
  param($RunState)
  if (-not $RunState.result.Ci_Blocklist_Active) {
    Set-CredentialValue -RunState $RunState -Path $RunState.ciCfg -Name 'VulnerableDriverBlocklistEnable' -Value ([int]$RunState.cfg.Baseline_Blocklist_Enable)
  }
}

function Invoke-CredentialRemediation {
  param($RunState)
  if ($RunState.canRemediate) {
    Set-CredentialLsaProtection -RunState $RunState
    Set-CredentialVbsEnable -RunState $RunState
    Set-CredentialPlatformSecurity -RunState $RunState
    Set-CredentialVbsLock -RunState $RunState
    Set-CredentialGuardFlags -RunState $RunState
    Set-CredentialHvciEnable -RunState $RunState
    Set-CredentialHvciLock -RunState $RunState
    Set-CredentialDriverBlocklist -RunState $RunState
    $RunState.result.RemediationPerformed = $RunState.result.RemediationActions.Count -gt 0
  }
}
