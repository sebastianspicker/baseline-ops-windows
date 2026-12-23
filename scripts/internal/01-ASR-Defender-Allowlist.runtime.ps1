#requires -version 5.1
<#
.SYNOPSIS
  Provides private Defender allowlist phases.
.DESCRIPTION
  Preserves normalization, risky-entry policy, remediation decisions, and reporting for the public capability.
#>

function Write-AllowlistConsole {
  param($RunState)
  $summaryObj = [pscustomobject]@{ ComputerName = $RunState.final.ComputerName
    Timestamp = $RunState.final.Timestamp
  }
  $findingsAL = ConvertTo-ArrayList -InputObject $script:Findings
  Write-ConsoleSummary -Summary $summaryObj -Findings $findingsAL `
    -CustomFields ([ordered]@{
      Mode = $(if ($RunState.final.Remediate) {
          'Remediate'
        }
        else {
          'Audit'
        })
      Baseline = $RunState.final.BaselineUsed
      JSON = $RunState.final.SourceJson
      Audit = $RunState.final.AuditPath
      JsonLoaded = [string]$RunState.final.JsonLoaded
      Add = [string]$RunState.final.TotalAdd
      Remove = [string]$RunState.final.TotalRemove
      Rejected = [string]$RunState.final.TotalRejected
      Errors = [string]$RunState.final.TotalErrors
      Result = $RunState.final.Result
    })
  Write-AllowlistNotes -RunState $RunState
  if ($RunState.final.PerCategory -and $RunState.final.PerCategory.Count -gt 0) {
    Write-UiLine "Per-category diff:" -ForegroundColor DarkGray
    foreach ($row in ($RunState.final.PerCategory | Sort-Object Name)) {
      Write-UiLine ("{0,-45}  Add={1,3}  Rem={2,3}  Rej={3,3}" -f $row.Name, $row.Add, $row.Remove, $row.Rejected) -ForegroundColor Gray
    }
  }
}

function Write-AllowlistNotes {
  param($RunState)
  if ($RunState.final.Notes -and $RunState.final.Notes.Count -gt 0) {
    Write-UiLine "Notes:" -ForegroundColor DarkGray
    foreach ($n in $RunState.final.Notes) {
      Write-UiLine ("- " + $n) -ForegroundColor DarkGray
    }
  }
}

function Get-AllowlistConfiguredPath {
  param($Config)
  $entry = $Config.PSObject.Properties['DefenderAllowlistPath']
  if (-not $entry) { return $null }
  # A share's owner would decide what Defender ignores, so only the command line may name one.
  if ($entry.Value -isnot [string] -or [string]::IsNullOrWhiteSpace($entry.Value) -or $entry.Value -match '^\s*[\\/]{2}') {
    throw 'Configuration file cannot be used: DefenderAllowlistPath must be a local file path.'
  }
  return $entry.Value
}

function Initialize-AllowlistSource {
  param($RunState)
  $cfg = Read-RequiredJsonFile -Path $RunState.ConfigPath
  if ($cfg -and -not $RunState.ExceptionsPath) {
    $RunState.ExceptionsPath = Get-AllowlistConfiguredPath -Config $cfg
  }

  $RunState.sourceJson = $(if ($RunState.ExceptionsPath) {
      $RunState.ExceptionsPath
    }
    else {
      "(not provided)"
    })

}

function Assert-AllowlistEntryType {
  param($Desired)
  foreach ($section in @($Desired.PSObject.Properties | Where-Object { $_.Name -in 'Defender', 'ASR', 'CFA' })) {
    foreach ($list in @($section.Value.PSObject.Properties)) {
      if (@($list.Value | Where-Object { $null -ne $_ -and $_ -isnot [string] }).Count -gt 0) {
        throw "Allowlist JSON cannot be used: $($section.Name).$($list.Name) must hold strings only."
      }
    }
  }
}

function Read-AllowlistDesired {
  param($RunState)
  if (-not $RunState.ExceptionsPath) {
    $RunState.jsonError = 'No allowlist JSON was given.'
    if ($RunState.StrictJson) {
      throw $RunState.jsonError
    }
    $RunState.baselineUsed = $RunState.BaselineMode
    return
  }
  # A list that was asked for but cannot be used is never replaced by a baseline.
  try {
    $RunState.desired = Read-RequiredJsonFile -Path $RunState.ExceptionsPath -Label 'Allowlist JSON'
    Assert-AllowlistEntryType -Desired $RunState.desired
    $RunState.jsonLoaded = $true
  }
  catch {
    Add-Finding -FindingList $script:Findings -Code 'ASR-AllowlistUnusable' -Severity 'High' -Message $_.Exception.Message
    throw
  }
}

function Initialize-AllowlistFallback {
  param($RunState)
  if (-not $RunState.jsonLoaded) {
    Add-Finding -FindingList $script:Findings -Code 'ASR-NoAllowlist' -Severity 'Medium' -Message "No allow-list was compared; the $($RunState.BaselineMode) baseline was used."
    switch ($RunState.BaselineMode) {
      'Current' {
        $RunState.notes.Add("No usable JSON; baseline applied: desired state equals current state (no changes).")
        $RunState.desired = Get-NullSafeDesiredFromCurrent -Preference $RunState.pref
      }
      'Minimum' {
        $RunState.notes.Add("No usable JSON; baseline applied: minimum baseline (conservative, no broad default exclusions).")
        $RunState.desired = Get-MinimumBaselineDesiredConfig -Preference $RunState.pref
      }
    }
  }

  if (-not $RunState.desired) {
    $RunState.baselineUsed = 'DefaultSchema'
    $RunState.notes.Add("Internal fallback used (empty schema).")
    $RunState.desired = Get-DefaultDesiredConfig
  }

}

function Get-AllowlistDiffs {
  param($Preference, $Desired)
  $jDef = $Desired.Defender
  $jAsr = $Desired.ASR
  $jCfa = $Desired.CFA

  # Without elevation Defender returns a notice instead of the exclusions.
  if (Test-IsAdmin) {
    Diff-Lists -Name 'ExclusionPath'        -Kind 'path'    -Current $Preference.ExclusionPath      -Desired $jDef.ExclusionPaths
    Diff-Lists -Name 'ExclusionProcess'     -Kind 'process' -Current $Preference.ExclusionProcess   -Desired $jDef.ExclusionProcesses
    Diff-Lists -Name 'ExclusionExtension'   -Kind 'ext'     -Current $Preference.ExclusionExtension -Desired $jDef.ExclusionExtensions
    Diff-Lists -Name 'AttackSurfaceReductionOnlyExclusions' -Kind 'path'   -Current $Preference.AttackSurfaceReductionOnlyExclusions -Desired $jAsr.OnlyExclusions
  }
  Diff-Lists -Name 'ControlledFolderAccessAllowedApplications' -Kind 'cfaapp' -Current $Preference.ControlledFolderAccessAllowedApplications -Desired $jCfa.AllowedApplications
  Diff-Lists -Name 'ControlledFolderAccessProtectedFolders'   -Kind 'folder' -Current $Preference.ControlledFolderAccessProtectedFolders   -Desired $jCfa.ProtectedFolders
}

function Initialize-AllowlistDiffs {
  param($RunState)
  if (-not (Test-IsAdmin)) {
    Add-Finding -FindingList $script:Findings -Code 'ASR-ExclusionsNotVisible' -Severity 'Medium' -Message 'Exclusions could not be checked: reading them needs an elevated session.'
  }
  $RunState.diffs = @(Get-AllowlistDiffs -Preference $RunState.pref -Desired $RunState.desired)

  $RunState.totalAdd = [int](($RunState.diffs | ForEach-Object { $_.ToAdd.Count } | Measure-Object -Sum).Sum)
  $RunState.totalRem = [int](($RunState.diffs | ForEach-Object { $_.ToRemove.Count } | Measure-Object -Sum).Sum)
  $RunState.totalBad = [int](($RunState.diffs | ForEach-Object { $_.Rejected.Count } | Measure-Object -Sum).Sum)

}

function Invoke-AllowlistDecision {
  param($RunState)
  $RunState.resultCode = $null
  $RunState.results = @()
  $RunState.errsFlat = @()

  if (($RunState.totalAdd + $RunState.totalRem + $RunState.totalBad) -eq 0) {
    $RunState.resultCode = "OK_NO_DRIFT"
    Write-HealthEvent -Id 3200 -Msg "Defender/ASR allowlist OK: no drift. JSON=$($RunState.sourceJson) Audit=$($RunState.AuditPath)" -Level Information -Source 'ASR-Defender-Allowlist'
  }
  elseif (-not $RunState.Remediate) {
    $RunState.resultCode = "DRIFT_NO_REMEDIATION"
    Write-HealthEvent -Id 3210 -Msg "Defender/ASR allowlist drift: add=$($RunState.totalAdd) remove=$($RunState.totalRem) rejected=$($RunState.totalBad) (no remediation). JSON=$($RunState.sourceJson) Audit=$($RunState.AuditPath)" -Level Warning -Source 'ASR-Defender-Allowlist'
    Add-AllowlistDriftFindings -Diffs $RunState.diffs
  }
  else {
    . Invoke-AllowlistRemediation -RunState $RunState
  }

}

function Assert-AllowlistRemediationPreconditions {
  param($RunState)
  if (-not $RunState.Remediate -or (Test-IsAdmin)) { return }
  Add-Finding -FindingList $script:Findings -Code 'ASR-ElevationRequired' -Severity 'High' -Message 'Remediate requires an elevated session; no Defender setting was changed.'
  throw 'Remediate requires an elevated session.'
}

function Assert-AllowlistJsonOrExplicitBaseline {
  param($RunState)
  if (-not $RunState.Remediate -or $RunState.jsonLoaded -or $RunState.BaselineExplicit) { return }
  Add-Finding -FindingList $script:Findings -Code 'ASR-AllowlistRequiredForRemediate' -Severity 'High' -Message 'Remediate needs the allowlist JSON or an explicit -BaselineMode; no Defender setting was changed.'
  throw 'Remediate needs the allowlist JSON or an explicit -BaselineMode.'
}

function Add-AllowlistDriftFindings {
  param($Diffs)
  foreach ($d in $Diffs) {
    if ($d.ToAdd.Count -gt 0) {
      Add-Finding -FindingList $script:Findings -Code 'ASR-Drift-Add' -Severity 'Low' -Message "ASR drift (missing): $($d.Name)" -Extra @{ Missing = $d.ToAdd }
    }
    if ($d.ToRemove.Count -gt 0) {
      Add-Finding -FindingList $script:Findings -Code 'ASR-Drift-Remove' -Severity 'Low' -Message "ASR drift (extra): $($d.Name)" -Extra @{ Extra = $d.ToRemove }
    }
    if ($d.Rejected.Count -gt 0) {
      Add-Finding -FindingList $script:Findings -Code 'ASR-Rejected' -Severity 'Medium' -Message "ASR risky entry rejected: $($d.Name)" -Extra @{ Rejected = $d.Rejected }
    }
  }
}

function Save-AllowlistPreviousState {
  param($RunState)
  if ($RunState.totalRem -eq 0 -or $WhatIfPreference) { return $true }
  try {
    $folder = Initialize-ProtectedDirectory -Path (Join-Path $env:ProgramData 'BaselineOpsForWindows/DefenderAllowlist') -Base $env:ProgramData
    $file = Join-Path $folder ('previous-{0}.json' -f (Get-Date).ToString('yyyyMMdd-HHmmss-fff'))
    $lists = @($RunState.diffs | ForEach-Object { [pscustomobject]@{ Name = $_.Name; Entries = @($_.Current) } })
    Save-Json -InputObject $lists -Path $file
    $RunState.notes.Add("Previous lists saved to $file")
    return $true
  }
  catch {
    $RunState.backupError = "The current lists could not be saved, so nothing was removed: $($_.Exception.Message)"
    return $false
  }
}

function Confirm-AllowlistResult {
  param($Result, $After)
  $missing = @($Result.Added | Where-Object { $After.ToAdd -contains $_ })
  $kept = @($Result.Removed | Where-Object { $After.ToRemove -contains $_ })
  $Result.Added = @($Result.Added | Where-Object { $missing -notcontains $_ })
  $Result.Removed = @($Result.Removed | Where-Object { $kept -notcontains $_ })
  if ($missing.Count -gt 0) { $Result.Errors = @($Result.Errors) + "Add not in effect for $($Result.Name): $($missing -join ', ')" }
  if ($kept.Count -gt 0) { $Result.Errors = @($Result.Errors) + "Remove not in effect for $($Result.Name): $($kept -join ', ')" }
}

function Invoke-AllowlistRemediation {
  param($RunState)
  $saved = Save-AllowlistPreviousState -RunState $RunState
  foreach ($d in $RunState.diffs) {
    $RunState.results += Apply-Diff -Diff $d -Remediate:$true -KeepEntries:(-not $saved)
  }
  # Only what Defender reports afterwards counts as changed.
  $after = @(Get-AllowlistDiffs -Preference (Get-MpPreference -ErrorAction Stop) -Desired $RunState.desired)
  foreach ($result in $RunState.results) {
    Confirm-AllowlistResult -Result $result -After ($after | Where-Object Name -eq $result.Name)
  }
  $RunState.errsFlat = @(@($RunState.backupError) + @($RunState.results | ForEach-Object { $_.Errors }) | Where-Object { $_ })
  Add-AllowlistDriftFindings -Diffs $after
  . Complete-AllowlistRemediation -RunState $RunState -After $after
}

function Complete-AllowlistRemediation {
  param($RunState, $After)
  $counts = "add=$($RunState.totalAdd) remove=$($RunState.totalRem) rejected=$($RunState.totalBad)"
  $where = "JSON=$($RunState.sourceJson) Audit=$($RunState.AuditPath)"
  if ($RunState.errsFlat.Count -gt 0) {
    $RunState.resultCode = "REMEDIATION_ERRORS"
    Add-Finding -FindingList $script:Findings -Code 'ASR-RemediationErrors' -Severity 'High' -Message 'Defender allowlist remediation reported errors.' -Extra @{ Errors = @($RunState.errsFlat) }
    Write-HealthEvent -Id 3210 -Msg ("Defender/ASR allowlist sync completed with errors. $counts $where`r`nErrors: " + ($RunState.errsFlat -join ' | ')) -Level Error -Source 'ASR-Defender-Allowlist'
  }
  elseif (@($After | Where-Object { $_.ToAdd.Count -or $_.ToRemove.Count }).Count -gt 0) {
    $RunState.resultCode = "DRIFT_NO_REMEDIATION"
    Write-HealthEvent -Id 3210 -Msg "Defender/ASR allowlist drift remains: $counts $where" -Level Warning -Source 'ASR-Defender-Allowlist'
  }
  else {
    $RunState.resultCode = "REMEDIATION_OK"
    Write-HealthEvent -Id 3200 -Msg "Defender/ASR allowlist sync OK. $counts $where" -Level Information -Source 'ASR-Defender-Allowlist'
  }
}

function Initialize-AllowlistResult {
  param($RunState)
  $perCategory = $RunState.diffs | ForEach-Object {
    [pscustomobject]@{
      Name = $_.Name
      Add = [int]$_.ToAdd.Count
      Remove = [int]$_.ToRemove.Count
      Rejected = [int]$_.Rejected.Count
    }
  }

  $RunState.final = [pscustomobject]@{
    Timestamp = (Get-Date).ToString("o")
    ComputerName = $env:COMPUTERNAME
    Remediate = [bool]$RunState.Remediate
    SourceJson = $RunState.sourceJson
    AuditPath = $RunState.AuditPath
    JsonLoaded = [bool]$RunState.jsonLoaded
    JsonError = $RunState.jsonError
    BaselineUsed = $RunState.baselineUsed
    Notes = @($RunState.notes)

    TotalAdd = $RunState.totalAdd
    TotalRemove = $RunState.totalRem
    TotalRejected = $RunState.totalBad
    TotalErrors = [int]@($RunState.errsFlat).Count
    Result = $RunState.resultCode

    Diffs = $RunState.diffs
    Results = $RunState.results
    ErrorsFlat = $RunState.errsFlat
    PerCategory = $perCategory
  }

}

function Initialize-AllowlistFailure {
  param($RunState)
  $msg = "Defender/ASR allowlist failed: $($_.Exception.Message)"
  Write-HealthEvent -Id 3210 -Msg $msg -Level Error -Source 'ASR-Defender-Allowlist'
  Add-Finding -FindingList $script:Findings -Code 'ASR-Failed' -Severity 'High' -Message $msg

  $RunState.final = [pscustomobject]@{
    Timestamp = (Get-Date).ToString("o")
    ComputerName = $env:COMPUTERNAME
    Remediate = [bool]$RunState.Remediate
    SourceJson = $(if ($RunState.ExceptionsPath) {
        $RunState.ExceptionsPath
      }
      else {
        "(not provided)"
      })
    AuditPath = $RunState.AuditPath
    JsonLoaded = $false
    JsonError = $msg
    BaselineUsed = 'None'
    Notes = @()

    TotalAdd = 0
    TotalRemove = 0
    TotalRejected = 0
    TotalErrors = 1
    Result = "FAILED"

    Diffs = @()
    Results = @()
    ErrorsFlat = @($msg)
    PerCategory = @()
  }

}

function Invoke-AllowlistRun {
  param($RunState)
  try {
    if (-not (Get-Command Get-MpPreference -ErrorAction SilentlyContinue)) {
      throw "Defender PowerShell module/cmdlets not available (Get-MpPreference missing)."
    }

    Assert-AllowlistRemediationPreconditions -RunState $RunState
    $RunState.pref = Get-MpPreference -ErrorAction Stop

    . Initialize-AllowlistSource -RunState $RunState
    $RunState.jsonLoaded = $false
    $RunState.jsonError = $null
    $RunState.baselineUsed = 'None'
    $RunState.notes = New-Object System.Collections.Generic.List[string]
    $RunState.desired = $null

    . Read-AllowlistDesired -RunState $RunState
    Assert-AllowlistJsonOrExplicitBaseline -RunState $RunState
    # Registering the source is a change, so it waits until the input is known to be usable.
    Initialize-AllowlistEventSource
    . Initialize-AllowlistFallback -RunState $RunState
    . Initialize-AllowlistDiffs -RunState $RunState
    . Invoke-AllowlistDecision -RunState $RunState
    . Initialize-AllowlistResult -RunState $RunState
    Write-AuditJson -Path $RunState.AuditPath -Object $RunState.final
    Write-AllowlistConsole -RunState $RunState
  }
  catch {
    . Initialize-AllowlistFailure -RunState $RunState
    Write-AuditJson -Path $RunState.AuditPath -Object $RunState.final
    Write-AllowlistConsole -RunState $RunState
  }

}

function Initialize-AllowlistEventSource {
  $null = Ensure-EventSource -Source 'ASR-Defender-Allowlist' -Mode $Mode -WhatIf:$WhatIfPreference

}

function New-AllowlistRunState {
  param([hashtable]$Inputs)
  $state = @{
    diffs = $null
    final = $null
    sourceJson = $null
    baselineUsed = $null
    desired = $null
    jsonLoaded = $null
    jsonError = $null
    totalAdd = $null
    totalRem = $null
    totalBad = $null
    resultCode = $null
    results = $null
    errsFlat = $null
    pref = $null
    notes = $null
    backupError = $null
    BaselineExplicit = $null
    ConfigPath = $null
    ExceptionsPath = $null
    AuditPath = $null
    StrictJson = $null
    BaselineMode = $null
    Remediate = $null
  }
  foreach ($key in $Inputs.Keys) { $state[$key] = $Inputs[$key] }
  return $state
}
