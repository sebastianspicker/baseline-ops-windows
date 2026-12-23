#requires -version 5.1
<#
.SYNOPSIS
  Capability-private console report of script 44.
.DESCRIPTION
  Host output only; the pipeline stays clean.
#>

function Write-ConsoleReportSection01 {
  param([hashtable]$RunState)
$RunState.findings = @($RunState.FindingList)

  $cTitle = [ConsoleColor]::Cyan
  $cInfo  = [ConsoleColor]::Gray
  $cOk    = [ConsoleColor]::Green
  $cWarn  = [ConsoleColor]::Yellow
  $cBad   = [ConsoleColor]::Red
  $cDim   = [ConsoleColor]::DarkGray

  $headerLine = ("=" * 54)

  Write-UiLine -Text "" -Color $cInfo
  Write-UiLine -Text $headerLine -Color $cDim
  Write-UiLine -Text "Defender Audit/Remediation" -Color $cTitle
  Write-UiLine -Text $headerLine -Color $cDim

  Write-UiLine -Text ("Computer : {0}" -f $RunState.Summary.ComputerName) -Color $cInfo
  Write-UiLine -Text ("OS       : {0}" -f $RunState.Summary.OS) -Color $cInfo
  Write-UiLine -Text ("Mode     : {0}" -f $RunState.Summary.Mode) -Color $cInfo
  Write-UiLine -Text ("Time     : {0}" -f $RunState.Summary.Timestamp) -Color $cInfo

  $findColor = if ($RunState.Summary.FindingsCount -eq 0) { $cOk } elseif ($RunState.Summary.FindingsCount -lt 3) { $cWarn } else { $cBad }
  Write-UiLine -Text ("Findings : {0}" -f $RunState.Summary.FindingsCount) -Color $findColor

  Write-UiLine -Text "" -Color $cInfo
  Write-UiLine -Text "Desired configuration:" -Color $cTitle
  Write-UiLine -Text ("  CFA            : {0}" -f $RunState.Summary.DesiredCFA) -Color $cInfo
  Write-UiLine -Text ("  NP             : {0}" -f $RunState.Summary.DesiredNP) -Color $cInfo
  Write-UiLine -Text ("  NP prereqs     : {0}" -f $RunState.Summary.ApplyNPPrereqs) -Color $cInfo
  Write-UiLine -Text ("  Disable UDP srv: {0}" -f $(if ($RunState.Summary.IsServer) { $RunState.Summary.DisableDatagram } else { "n/a" })) -Color $cInfo

  Write-UiLine -Text "" -Color $cInfo
  Write-UiLine -Text "Before -> After:" -Color $cTitle

  function Write-StateDelta {
    param([string]$Name, [string]$From, [string]$To)
    $color = if ($From -eq $To) { $cOk } else { $cWarn }
    Write-UiLine -Text ("  {0,-14}: {1} -> {2}" -f $Name, $From, $To) -Color $color
  }

  Write-StateDelta -Name 'CFA' -From $RunState.Before.ControlledFolderAccess -To $RunState.After.ControlledFolderAccess
}

function Write-ConsoleReportSection02 {
  param([hashtable]$RunState)
Write-StateDelta -Name 'NP'  -From $RunState.Before.NetworkProtection      -To $RunState.After.NetworkProtection

  if ($RunState.Summary.IsServer) {
    Write-StateDelta -Name 'NP OnServer'  -From ([string]$RunState.Before.AllowNPOnWinServer)   -To ([string]$RunState.After.AllowNPOnWinServer)
    Write-StateDelta -Name 'NP DownLevel' -From ([string]$RunState.Before.AllowNPDownLevel)     -To ([string]$RunState.After.AllowNPDownLevel)
    Write-StateDelta -Name 'Datagrams'    -From ([string]$RunState.Before.AllowDatagramOnServer)-To ([string]$RunState.After.AllowDatagramOnServer)
  }
}

function Write-ConsoleReportSection03 {
  param([hashtable]$RunState)
if ($RunState.findings.Count -gt 0) {
    Write-UiLine -Text "" -Color $cInfo
    Write-UiLine -Text "Findings (top 20):" -Color $cTitle

    foreach ($f in ($RunState.findings | Select-Object -First 20)) {
      $sevColor = switch ($f.Severity) {
        'High'   { $cBad }
        'Medium' { $cWarn }
        default  { $cInfo }
      }
      Write-UiLine -Text ("  [{0}] {1}: {2}" -f $f.Severity, $f.Code, $f.Message) -Color $sevColor
    }

    if ($RunState.findings.Count -gt 20) {
      Write-UiLine -Text ("  (Only first 20 shown; total findings: {0})" -f $RunState.findings.Count) -Color $cDim
    }
  }
}

function Write-ConsoleReportSection04 {
  param([hashtable]$RunState)
if ($RunState.Summary.ExportPath) {
    Write-UiLine -Text "" -Color $cInfo
    Write-UiLine -Text ("CSV export : {0}" -f $RunState.Summary.ExportPath) -Color $cDim
  }

  Write-UiLine -Text "" -Color $cInfo
}

function Write-ConsoleReport {
  param(
    [Parameter(Mandatory)]$Summary,
    [Parameter(Mandatory)]$Before,
    [Parameter(Mandatory)]$After,
    [object[]]$FindingList = @()
  , [hashtable]$RunState)
  $RunState.After = $After
  $RunState.Before = $Before
  $RunState.FindingList = $FindingList
  $RunState.Summary = $Summary

    . Write-ConsoleReportSection01 -RunState $RunState
    . Write-ConsoleReportSection02 -RunState $RunState
    . Write-ConsoleReportSection03 -RunState $RunState
    . Write-ConsoleReportSection04 -RunState $RunState
}
