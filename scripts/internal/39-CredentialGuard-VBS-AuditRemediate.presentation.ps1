#requires -version 5.1
<#
.SYNOPSIS
  Capability-private console summary of script 39.
.DESCRIPTION
  Host output only; the pipeline stays clean.
#>

function Write-PrettySummarySection01 {
  param([hashtable]$RunState)
$cGood   = 'Green'
  $cWarn   = 'Yellow'
  $cBad    = 'Red'
  $cInfo   = 'Cyan'
  $cDim    = 'DarkGray'

  function Show-Kv {
    param(
      [string]$Key,
      [string]$Value,
      [string]$Color
    )
    if (-not $Color) { $Color = 'Gray' }
    Write-UiLine ("{0,-30}: " -f $Key) -NoNewline -ForegroundColor $cDim
    Write-UiLine $Value -ForegroundColor $Color
  }

  # Precompute colors/strings (avoid inline if-expressions in argument position in PS 5.1).
  $RunState.compliant = [bool]$RunState.Result.Summary.Compliant
  $reboot    = [bool]$RunState.Result.Summary.RebootRequired

  $compliantColor = if ($RunState.compliant) { $cGood } else { $cBad }
  $rebootColor    = if ($reboot) { $cWarn } else { $cGood }
  $modeColor      = if ($RunState.Result.Summary.Mode -eq 'Remediate') { $cWarn } else { $cInfo }

  $findingsCount = [int]$RunState.Result.Summary.FindingsCount
  $findingsColor = if ($findingsCount -gt 0) { $cWarn } else { $cGood }

  Write-Section -Title 'Credential Guard / VBS'
  Show-Kv -Key 'ComputerName' -Value ([string]$RunState.Result.Summary.ComputerName) -Color $cInfo
  Show-Kv -Key 'Mode' -Value ([string]$RunState.Result.Summary.Mode) -Color $modeColor
  Show-Kv -Key 'Compliant (registry)' -Value ([string]$RunState.compliant) -Color $compliantColor
  Show-Kv -Key 'Reboot required' -Value ([string]$reboot) -Color $rebootColor
  Show-Kv -Key 'Findings count' -Value ([string]$findingsCount) -Color $findingsColor

  Write-Section -Title 'Target (effective)'
  Show-Kv -Key 'EnableVBS' -Value '1' -Color $cInfo
  Show-Kv -Key 'RequirePlatformSecurityFeatures' -Value ([string]$RunState.Result.Summary.Target.RequirePlatformSecurityFeatures) -Color $cInfo
  Show-Kv -Key 'LsaCfgFlags' -Value ([string]$RunState.Result.Summary.Target.LsaCfgFlags) -Color $cInfo
}

function Write-PrettySummarySection02 {
  param([hashtable]$RunState)
Write-Section -Title 'State (before -> after)'
  $b = $RunState.Result.Current
  $a = $RunState.Result.After

  $enableLine = ("{0} -> {1}" -f $b.EnableVirtualizationBasedSecurity, $a.EnableVirtualizationBasedSecurity)
  $rpsfLine   = ("{0} -> {1}" -f $b.RequirePlatformSecurityFeatures,   $a.RequirePlatformSecurityFeatures)
  $lsaLine    = ("{0} -> {1}" -f $b.LsaCfgFlags,                       $a.LsaCfgFlags)

  $enableColor = if ($a.EnableVirtualizationBasedSecurity -eq 1) { $cGood } else { $cBad }
  $rpsfColor   = if ($a.RequirePlatformSecurityFeatures -in 1, 3) { $cGood } else { $cBad }
  $lsaColor    = if ($a.LsaCfgFlags -in 1, 2) { $cGood } else { $cBad }

  Show-Kv -Key 'EnableVBS' -Value $enableLine -Color $enableColor
  Show-Kv -Key 'RequirePlatformSecurityFeatures' -Value $rpsfLine -Color $rpsfColor
  Show-Kv -Key 'LsaCfgFlags' -Value $lsaLine -Color $lsaColor
}

function Write-PrettySummarySection04 {
  param([hashtable]$RunState)
if ($RunState.Result.Summary.Changes -and $RunState.Result.Summary.Changes.Count -gt 0) {
    Write-Section -Title 'Changes'
    foreach ($c in $RunState.Result.Summary.Changes) {
      Write-UiLine ("- {0}" -f $c) -ForegroundColor $cInfo
    }
  }
}

function Write-PrettySummarySection05 {
  param([hashtable]$RunState)
if ($RunState.Result.Findings -and $RunState.Result.Findings.Count -gt 0) {
    Write-Section -Title 'Findings'
    foreach ($f in $RunState.Result.Findings) {
      $sevColor = Get-SeverityColor -Severity ([string]$f.Severity)
      Write-UiLine ("- [{0}] {1}: {2}" -f $f.Severity, $f.Code, $f.Message) -ForegroundColor $sevColor
    }
  }

  Write-UiLine ''
}

function Write-PrettySummary {
  param([Parameter(Mandatory)][object]$Result, [hashtable]$RunState)
  $RunState.Result = $Result

  # Host-only output. Do NOT use Write-Output here (keeps pipeline clean).
    . Write-PrettySummarySection01 -RunState $RunState
    . Write-PrettySummarySection02 -RunState $RunState
    . Write-PrettySummarySection04 -RunState $RunState
    . Write-PrettySummarySection05 -RunState $RunState
}
