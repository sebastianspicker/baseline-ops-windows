#requires -version 5.1
<#
.SYNOPSIS
  Provides private Defender allowlist phases.
.DESCRIPTION
  Preserves normalization, risky-entry policy, remediation decisions, and reporting for the public capability.
#>

function Get-DefaultDesiredConfig {
  [CmdletBinding()]
  param()

  [pscustomobject]@{
    Defender = [pscustomobject]@{
      ExclusionPaths = @()
      ExclusionProcesses = @()
      ExclusionExtensions = @()
    }
    ASR = [pscustomobject]@{
      OnlyExclusions = @()
    }
    CFA = [pscustomobject]@{
      AllowedApplications = @()
      ProtectedFolders = @()
    }
  }
}

function Get-NullSafeDesiredFromCurrent {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory = $true)][object]$Preference
  )

  [pscustomobject]@{
    Defender = [pscustomobject]@{
      ExclusionPaths = @($Preference.ExclusionPath)
      ExclusionProcesses = @($Preference.ExclusionProcess)
      ExclusionExtensions = @($Preference.ExclusionExtension)
    }
    ASR = [pscustomobject]@{
      OnlyExclusions = @($Preference.AttackSurfaceReductionOnlyExclusions)
    }
    CFA = [pscustomobject]@{
      AllowedApplications = @($Preference.ControlledFolderAccessAllowedApplications)
      ProtectedFolders = @($Preference.ControlledFolderAccessProtectedFolders)
    }
  }
}

function Get-MinimumBaselineDesiredConfig {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory = $true)][object]$Preference
  )

  # Minimal baseline philosophy (safe by default):
  # - Do not add broad AV exclusions (Microsoft generally recommends avoiding unnecessary exclusions).
  # - Keep ASR-only exclusions empty (avoid weakening ASR without evidence).
  # - Keep CFA allow-app list empty (avoid allowing extra apps by default).
  # - Do not force protected folders here: Windows system folders are protected by default; forcing additional folders
  #   without context can cause app compatibility issues.
  #
  # Only the three Defender lists are copied from the current state; the ASR-only exclusions, CFA allowed
  # applications and CFA protected folders below are emptied, so Remediate removes the current entries.
  $cur = Get-NullSafeDesiredFromCurrent -Preference $Preference

  [pscustomobject]@{
    Defender = [pscustomobject]@{
      ExclusionPaths = @($cur.Defender.ExclusionPaths)
      ExclusionProcesses = @($cur.Defender.ExclusionProcesses)
      ExclusionExtensions = @($cur.Defender.ExclusionExtensions)
    }
    ASR = [pscustomobject]@{
      OnlyExclusions = @()   # baseline: none
    }
    CFA = [pscustomobject]@{
      AllowedApplications = @()  # baseline: none
      ProtectedFolders = @()  # baseline: none (system defaults already exist)
    }
  }
}

function Write-AuditJson {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory = $true)][AllowEmptyString()][string]$Path,
    [Parameter(Mandatory = $true)][object]$Object
  )

  if ([string]::IsNullOrWhiteSpace($Path)) {
    return
  }
  try {
    Save-Json -InputObject $Object -Path $Path -Depth 12
  }
  catch {
    Add-Finding -FindingList $script:Findings -Code 'ASR-AuditFileNotWritten' -Severity 'High' -Message "The audit file could not be written: $($_.Exception.Message)"
  }
}

function To-NormList {
  [CmdletBinding()]
  param(
    [Alias('Input')]
    [object]$InputValue,
    [ValidateSet('path', 'process', 'ext', 'generic', 'cfaapp', 'folder')][string]$Kind = 'generic'
  )

  if (-not $InputValue) {
    return @()
  }

  $arr = New-Object System.Collections.Generic.List[string]
  foreach ($v in @($InputValue)) {
    if ($null -eq $v) {
      continue
    }
    $s = ([string]$v).Trim()
    if ([string]::IsNullOrWhiteSpace($s)) {
      continue
    }

    $arr.Add((ConvertTo-AllowlistItem -Text $s -Kind $Kind))
  }

  return $arr | Where-Object { $_.Length -gt 0 } | Sort-Object -Unique
}

function Apply-Diff {
  [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
  param(
    [Parameter(Mandatory = $true)][pscustomobject]$Diff,
    [switch]$Remediate,
    [switch]$KeepEntries
  )

  $name = [string]$Diff.Name
  $errors = New-Object System.Collections.Generic.List[string]
  $added = @()
  $removed = @()

  if ($Remediate) {
    if (Invoke-AllowlistAddition -DecisionContext $PSCmdlet) { $added = @($Diff.ToAdd) }

    try {
      if (-not $KeepEntries -and $Diff.ToRemove.Count -gt 0) {
        if ($PSCmdlet.ShouldProcess($name, "Remove Defender allowlist entries")) {
          Remove-AllowlistPreference -Name $name -Entries $Diff.ToRemove
          $removed = @($Diff.ToRemove)
        }
      }
    }
    catch {
      $errors.Add("Remove failed for ${name}: $($_.Exception.Message)")
    }
  }

  [pscustomobject]@{
    Name = $name
    Added = $added
    Removed = $removed
    Rejected = @($Diff.Rejected)
    Errors = @($errors)
  }
}

function ConvertTo-AllowlistItem {
  param([string]$Text, [string]$Kind)
  $s = $Text
  switch ($Kind) {
    'path' {
      return ConvertTo-AllowlistPath -Text $s
    }
    'folder' {
      return ConvertTo-AllowlistPath -Text $s
    }
    'process' {
      return $s.ToLowerInvariant()
    }
    'ext' {
      $t = $s.ToLowerInvariant()
      if ($t -notmatch '^\.' ) {
        $t = '.' + $t
      }
      return $t
    }
    'cfaapp' {
      return $s.ToLowerInvariant()
    }
    default {
      return $s
    }
  }
}
function Add-AllowlistPreference {
  param([string]$Name, $Entries)
  switch ($name) {
    'ExclusionPath' {
      Add-MpPreference -ExclusionPath $Entries -ErrorAction Stop
    }
    'ExclusionProcess' {
      Add-MpPreference -ExclusionProcess $Entries -ErrorAction Stop
    }
    'ExclusionExtension' {
      Add-MpPreference -ExclusionExtension $Entries -ErrorAction Stop
    }
    'AttackSurfaceReductionOnlyExclusions' {
      Add-MpPreference -AttackSurfaceReductionOnlyExclusions $Entries -ErrorAction Stop
    }
    'ControlledFolderAccessAllowedApplications' {
      Add-MpPreference -ControlledFolderAccessAllowedApplications $Entries -ErrorAction Stop
    }
    'ControlledFolderAccessProtectedFolders' {
      Add-MpPreference -ControlledFolderAccessProtectedFolders $Entries -ErrorAction Stop
    }
    default {
    }
  }
}
function Remove-AllowlistPreference {
  param([string]$Name, $Entries)
  switch ($name) {
    'ExclusionPath' {
      Remove-MpPreference -ExclusionPath $Entries -ErrorAction Stop
    }
    'ExclusionProcess' {
      Remove-MpPreference -ExclusionProcess $Entries -ErrorAction Stop
    }
    'ExclusionExtension' {
      Remove-MpPreference -ExclusionExtension $Entries -ErrorAction Stop
    }
    'AttackSurfaceReductionOnlyExclusions' {
      Remove-MpPreference -AttackSurfaceReductionOnlyExclusions $Entries -ErrorAction Stop
    }
    'ControlledFolderAccessAllowedApplications' {
      Remove-MpPreference -ControlledFolderAccessAllowedApplications $Entries -ErrorAction Stop
    }
    'ControlledFolderAccessProtectedFolders' {
      Remove-MpPreference -ControlledFolderAccessProtectedFolders $Entries -ErrorAction Stop
    }
    default {
    }
  }
}

. (Join-Path $PSScriptRoot '01-ASR-Defender-Allowlist.runtime.ps1')
. (Join-Path $PSScriptRoot '01-ASR-Defender-Allowlist.paths.ps1')

function Invoke-AllowlistAddition {
  param($DecisionContext)
  try {
    if ($Diff.ToAdd.Count -gt 0) {
      if ($DecisionContext.ShouldProcess($name, "Add Defender allowlist entries")) {
        Add-AllowlistPreference -Name $name -Entries $Diff.ToAdd
        return $true
      }
    }
  }
  catch {
    $errors.Add("Add failed for ${name}: $($_.Exception.Message)")
  }
  return $false
}

function ConvertTo-AllowlistPath {
  param([string]$Text)
  $s = $Text
  $t = $s.TrimEnd('\', '/')
  if ($t.Length -eq 2 -and $t -match '^[a-zA-Z]:$') {
    $t = $t + '\'
  }
  # For UNC paths, ensure we don't accidentally trim the root if it was just \\server\share\
  if ($s -like '\\*\*' -and $t -notlike '\\*\*') {
    $t = $s
  }
  return $t.ToLowerInvariant()
}
