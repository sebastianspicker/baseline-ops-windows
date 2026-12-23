#requires -version 5.1
<#
.SYNOPSIS
  Provides private artifact collection phases.
.DESCRIPTION
  Preserves protected evidence paths, bounded observations, trigger decisions, and artifact proof ordering within this capability.
#>

function Add-ArtifactCollectorResult {
  param($RunState, $Result)
  foreach ($message in $Result.Errors) {
    [void]$RunState.errors.Add($message)
  }
  foreach ($note in @($Result.Notes | Where-Object { $_ })) {
    $RunState.summary.Notes += $note
  }
  foreach ($source in @($Result.Unreadable | Where-Object { $_ })) {
    $RunState.summary.Notes += $source
    [void](Add-Finding -FindingList $script:Findings -Code 'Grabber-SourceUnreadable' -Severity 'Medium' -Message "Could not be checked: $source")
  }
}

function Collect-ArtifactProcesses {
  param($RunState)
  # Processes
  $RunState.pDir = Join-Path $RunState.work 'process'
  $pRes = Collect-Processes -outDir $RunState.pDir -cat $RunState.cat -hashAll:$RunState.HashAllProcesses
  $RunState.summary.Counts.Processes = Safe-ToInt $pRes.Counts.Count 0
  Add-ArtifactCollectorResult -RunState $RunState -Result $pRes
}

function Collect-ArtifactNetwork {
  param($RunState)
  # Network
  $nDir = Join-Path $RunState.work 'network'
  $nRes = Collect-Network -outDir $nDir
  $RunState.summary.Counts.Network = $nRes.Counts
  Add-ArtifactCollectorResult -RunState $RunState -Result $nRes
}

function Collect-ArtifactTasks {
  param($RunState)
  # Tasks
  $tDir = Join-Path $RunState.work 'tasks'
  $tRes = Collect-Tasks -outDir $tDir -cat $RunState.cat
  $RunState.summary.Counts.Tasks = $tRes.Counts
  Add-ArtifactCollectorResult -RunState $RunState -Result $tRes
  if ((Safe-ToInt $tRes.Counts.Suspicious 0) -gt 0) {
    $RunState.hasFindings = $true
  }
}

function Collect-ArtifactWmi {
  param($RunState)
  # WMI persistence
  $wDir = Join-Path $RunState.work 'wmi'
  $wRes = Collect-WmiPersistence -outDir $wDir
  $RunState.summary.Counts.WMI = $wRes.Counts
  Add-ArtifactCollectorResult -RunState $RunState -Result $wRes
  foreach ($entry in @($wRes.Entries | Where-Object { $_ })) {
    [void](Add-Finding -FindingList $script:Findings -Code 'Grabber-WmiPersistence' -Severity 'Medium' -Message "WMI persistence entry: $entry")
    $RunState.hasFindings = $true
  }
}

function Collect-ArtifactAutoruns {
  param($RunState)
  # Autoruns
  $aDir = Join-Path $RunState.work 'autoruns'
  $aRes = Export-Autoruns -outDir $aDir
  $RunState.summary.Counts.Autoruns = $aRes.Counts
  Add-ArtifactCollectorResult -RunState $RunState -Result $aRes
}

function Collect-ArtifactSamples {
  param($RunState)
  $RunState.sDir = Join-Path $RunState.work 'samples'
  [void](Ensure-Directory $RunState.sDir)

  $RunState.maxFileMB = Safe-ToInt $RunState.tr.MaxFileMB (Safe-ToInt $RunState.cat.Samples.MaxFileSizeMB 20)
  $RunState.maxTotalMB = Safe-ToInt $RunState.tr.MaxTotalMB (Safe-ToInt $RunState.cat.Samples.MaxTotalMB 100)
  $RunState.totalBytes = [ref]([int64]0)

  $procCsv = Join-Path $RunState.pDir 'processes.csv'
  if (Test-Path -LiteralPath $procCsv) {
    $procList = Import-Csv -Path $procCsv
    foreach ($row in $procList) {
      Add-ArtifactSample -RunState $RunState -Row $row
    }
  }
  else {
    [void]$RunState.errors.Add("samples: processes.csv missing")
  }

  $copiedCount = @($RunState.summary.Samples | Where-Object { $_.Copied }).Count
  $RunState.summary.Counts.Samples = @{
    Copied = $copiedCount
    MaxFileMB = $RunState.maxFileMB
    MaxTotalMB = $RunState.maxTotalMB
  }
  if ($copiedCount -gt 0) {
    $RunState.hasFindings = $true
  }

}

function Add-ArtifactSampleRefusal {
  param($RunState, [string]$Path, [string]$Reason)
  # The size limits are policy; anything else is a failed copy.
  if ($Reason -in 'file-too-large', 'quota-exceeded') {
    $RunState.summary.Notes += "sample left out ($Reason): $Path"
  }
  else {
    [void]$RunState.errors.Add("sample copy failed for ${Path}: $Reason")
  }
}

function Add-ArtifactSample {
  param($RunState, $Row)
  $path = [string]$row.Path
  if (-not $path) {
    return
  }
  if (-not (Test-Path -LiteralPath $path)) {
    return
  }

  $pick = Test-ArtifactRegexMatch -Value $path -RegexList @($RunState.cat.Samples.__PathIncludeRegex)
  if (-not $pick) {
    return
  }

  if (Safe-ToBool $RunState.cat.Samples.OnlyUnsignedOrUnknown $true) {
    if ($row.Signed -eq 'True') {
      return
    }
  }

  $okc, $dstOrWhy = Copy-ToEvidence -SourcePath $path -EvidenceBaseDir $RunState.sDir -MaxFileSizeMB $RunState.maxFileMB -MaxTotalMB $RunState.maxTotalMB -RunningTotalBytes $RunState.totalBytes
  $sha = $null
  if ($okc) {
    $sha = Get-FileSha256 -Path $dstOrWhy
    [void](Add-Finding -FindingList $script:Findings -Code 'Grabber-SampleCollected' -Severity 'Low' -Message "Suspicious sample collected: $path" -Extra @{ Path = $path
        Sha256 = $sha
        Evidence = $dstOrWhy
      })
  }

  else {
    Add-ArtifactSampleRefusal -RunState $RunState -Path $path -Reason $dstOrWhy
  }

  $RunState.summary.Samples += [pscustomobject]@{
    Source = $path
    Copied = [bool]$okc
    Info = $dstOrWhy
    Sha256 = $sha
  }
}
