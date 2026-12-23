#requires -version 5.1
<#
.SYNOPSIS
  Provides private transactional deployment phases.
.DESCRIPTION
  Preserves validated source acquisition, protected destination boundaries, commit recovery, and cleanup. The public bootstrap validates and retains every private file until its functions are loaded.
#>

function Assert-CopyLocalSourceArguments {
  param($RunState)
  # Validate deployment parameters to prevent option injection and unsafe paths.
  if ($RunState.RepoUrl -match '^\s*-') {
    throw 'RepoUrl must not start with "-" or leading whitespace (option injection prevention).'
  }
  if (-not [string]::IsNullOrWhiteSpace($RunState.RepoPath) -and $RunState.RepoPath -match '^\s*-') {
    throw 'RepoPath must not start with "-" or leading whitespace (option injection prevention).'
  }
  Assert-CopyLocalCommitArgument -RunState $RunState
}

function Assert-CopyLocalCommitArgument {
  param($RunState)
  if (-not [string]::IsNullOrWhiteSpace($RunState.RepoRef) -and $RunState.RepoRef -match '^\s*-') {
    throw 'RepoRef must not start with "-" or leading whitespace (option injection prevention).'
  }
  if (-not [string]::IsNullOrWhiteSpace($RunState.RepoRef) -and
    $RunState.RepoRef -notmatch '^[a-fA-F0-9]{40}([a-fA-F0-9]{24})?$') {
    throw 'RepoRef must be a full 40- or 64-character commit identifier; branches and tags are not accepted.'
  }
  if (-not [string]::IsNullOrWhiteSpace($RunState.RepoRef) -and -not (Test-ValidGitRef -Ref $RunState.RepoRef)) {
    throw "RepoRef '$($RunState.RepoRef)' is not a valid git ref (contains invalid characters or patterns)."
  }
}

function Assert-CopyLocalDestinationArgument {
  param($RunState)
  if ([string]::IsNullOrWhiteSpace($RunState.DestinationRoot)) {
    throw 'DestinationRoot is required; pass the protected installation root explicitly.'
  }
  # A relative path would mean the process folder here and the PowerShell location later.
  if (-not [System.IO.Path]::IsPathRooted($RunState.DestinationRoot) -or $RunState.DestinationRoot -match '^[A-Za-z]:(?![\\/])') {
    throw 'DestinationRoot must be a full path.'
  }
  if (-not (Test-LocalDrivePath -Path $RunState.DestinationRoot)) {
    throw 'DestinationRoot must be on a local drive: on a network share another computer decides who may write.'
  }
  $destRootFull = [System.IO.Path]::GetFullPath($RunState.DestinationRoot)
  $destVolumeRoot = [System.IO.Path]::GetPathRoot($destRootFull)
  $separatorChars = @([System.IO.Path]::DirectorySeparatorChar, [System.IO.Path]::AltDirectorySeparatorChar)
  $destRootNormalized = $destRootFull.TrimEnd($separatorChars)
  $destVolumeNormalized = $destVolumeRoot.TrimEnd($separatorChars)
  if ([string]::IsNullOrWhiteSpace($destVolumeRoot) -or $destRootNormalized -eq $destVolumeNormalized) {
    throw 'DestinationRoot must be a subdirectory, not a volume root (e.g. use D:\BaselineOps not D:\).'
  }

}

function Assert-CopyLocalCloneOverlap {
  param($RunState)
  # A clone path in a deployed tree would collide with transactional replacement.
  # This is never safe.
  if (-not [string]::IsNullOrWhiteSpace($RunState.RepoPath) -and
    (Test-RepoPathOverlapsDeploymentTarget -RepoPath $RunState.RepoPath -DestinationRoot $RunState.DestinationRoot)) {
    throw 'RepoPath must not equal or be contained by DestinationRoot\\scripts or DestinationRoot\\lib.'
  }

}

function Write-CopyLocalResult {
  param($RunState, [object[]]$Findings, $Summary)
  $v2Result = Get-V2ResultObject -ScriptName '00-Copy-Local.ps1' -Mode $RunState.Mode -Result $RunState.resultToken `
    -Findings $Findings -Summary ([pscustomobject]$Summary) -Metadata @{}
  Write-ResultObject -ResultObject $v2Result -OutputFormat $RunState.OutputFormat -OutputPath $RunState.OutputPath
  if ($RunState.PassThru) {
    $v2Result
  }
}

function Write-CopyLocalSkipped {
  param($RunState)
  $RunState.resultToken = if ($RunState.Strict) { 'FAIL' } else { 'WARN' }
  $finding = if ($RunState.Mode -ne 'Remediate') {
    @{ Code = 'COPY-LOCAL-AUDIT-ONLY'; Message = 'Nothing was installed: Audit only checks the arguments. Use -Mode Remediate to install.' }
  } else {
    @{ Code = 'COPY-LOCAL-EXECUTION-SKIPPED'; Message = 'Nothing was installed: WhatIf was used or the confirmation was declined.' }
  }
  Write-CopyLocalResult -RunState $RunState -Findings @([pscustomobject]@{ Code = $finding.Code; Severity = 'Medium'; Message = $finding.Message }) `
    -Summary ([ordered]@{ DestinationRoot = $RunState.DestinationRoot; RepoPath = $RunState.RepoPath; Executed = $false; DeploymentCommitted = $false })
}

function Get-CopyLocalLeftoverFinding {
  param($RunState)
  if ($RunState.leftovers.Count -eq 0) {
    return
  }
  return [pscustomobject]@{
    Code = 'COPY-LOCAL-TEMPORARY-RESIDUE'
    Severity = 'Medium'
    Message = "Temporary folders could not be removed: $($RunState.leftovers -join ', ')"
    Data = [pscustomobject]@{ Residue = $RunState.leftovers }
  }
}

function Write-CopyLocalSuccess {
  param($RunState)
  Write-UiLine "Installed scripts/ and lib/ from commit $($RunState.resolvedCommit) to $($RunState.DestinationRoot)"
  $findings = @($RunState.findings) + @(Get-CopyLocalLeftoverFinding -RunState $RunState)
  $RunState.resultToken = Get-CopyLocalSuccessToken -Findings $findings -Strict $RunState.Strict
  Write-CopyLocalResult -RunState $RunState -Findings $findings -Summary ([ordered]@{
      DestinationRoot = $RunState.DestinationRoot
      RepoPath = $RunState.RepoPath
      RepoRef = $RunState.RepoRef
      Commit = $RunState.resolvedCommit
      DeploymentCommitted = $true
      BackupResidue = $RunState.backupResidue
    })
}

function Get-CopyLocalSuccessToken {
  param([object[]]$Findings, [bool]$Strict)
  if ($Findings.Count -eq 0) {
    return 'OK'
  }
  if ($Strict) {
    return 'FAIL'
  }
  return 'WARN'
}

function Write-CopyLocalFailure {
  param($RunState, $ErrorRecord)
  $errorMessage = $ErrorRecord.Exception.Message
  $RunState.resultToken = 'FAIL'
  $findings = @([pscustomobject]@{ Code = 'COPY-LOCAL-TERMINAL-FAIL'; Severity = 'High'; Message = $errorMessage })
  if ($RunState.deploymentCommitted) {
    $findings += [pscustomobject]@{
      Code = 'COPY-LOCAL-COMMITTED-WITH-ERROR'
      Severity = 'High'
      Message = "The new version from commit $($RunState.resolvedCommit) is installed in $($RunState.DestinationRoot); a later step failed."
    }
  }
  if ($RunState.rollbackResidue.Count -gt 0) {
    $findings += [pscustomobject]@{
      Code = 'COPY-LOCAL-DEPLOYMENT-ROLLBACK-RESIDUE'
      Severity = 'High'
      Message = 'Deployment rollback could not prove every target invariant; affected targets and retained backups are recorded in Data.'
      Data = [pscustomobject]@{ RollbackResidue = $RunState.rollbackResidue }
    }
  }
  $findings += @(Get-CopyLocalLeftoverFinding -RunState $RunState)
  Write-CopyLocalResult -RunState $RunState -Findings $findings -Summary ([ordered]@{
      Error = $errorMessage
      DeploymentCommitted = [bool]$RunState.deploymentCommitted
      RollbackResidue = $RunState.rollbackResidue
    })
}

function Clear-CopyLocalRun {
  param($RunState)
  if ($null -ne $RunState.gitExecutableLock) {
    $RunState.gitExecutableLock.Dispose()
  }
  if ($RunState.gitEnvironmentActive) {
    Restore-CopyLocalGitEnvironment -Snapshot $RunState.gitEnvironmentSnapshot
  }
  Remove-CopyLocalTemporaryDirectories -RunState $RunState
  if (-not $RunState.deploymentCommitted -and $RunState.destinationCreatedPaths.Count -gt 0) {
    Remove-CopyLocalEmptyCreatedDirectory -CreatedPaths $RunState.destinationCreatedPaths -Confirm:$false
  }
  if ($null -ne $RunState.destinationLock) {
    $RunState.destinationLock.Dispose()
  }

}

function Invoke-CopyLocalDeployment {
  param($RunState)
  # Validate the source before any staging or destination state changes.
  Assert-CopyLocalRepositoryUrl -RunState $RunState
  Open-CopyLocalGitExecutable -RunState $RunState
  Initialize-CopyLocalDeployment -RunState $RunState
  Initialize-CopyLocalGitEnvironment -RunState $RunState
  Invoke-CopyLocalClone -RunState $RunState
  Resolve-CopyLocalCommit -RunState $RunState
  Assert-CopyLocalSourceTree -RunState $RunState
  Copy-CopyLocalDeploymentStage -RunState $RunState
  Assert-CopyLocalCommitBoundary -RunState $RunState
  Invoke-CopyLocalDeploymentSwap -RunState $RunState
  Complete-CopyLocalDeployment -RunState $RunState
}

function New-CopyLocalRunState {
  param([hashtable]$Inputs)
  $RunState = @{}
  foreach ($key in $Inputs.Keys) {
    $RunState[$key] = $Inputs[$key]
  }
  $RunState.gitExecutableLock = $null
  $RunState.hooksPath = $null
  $RunState.deployStage = $null
  $RunState.stagingRoot = $null
  $RunState.clonePath = $null
  $RunState.destinationLock = $null
  $RunState.destinationCreatedPaths = New-Object System.Collections.Generic.List[string]
  $RunState.deploymentCommitted = $false
  $RunState.rollbackResidue = @()
  $RunState.leftovers = @()
  $RunState.gitEnvironmentSnapshot = New-Object System.Collections.Generic.List[object]
  $RunState.gitEnvironmentActive = $false
  return $RunState
}

function Remove-CopyLocalTemporaryDirectories {
  param($RunState)
  foreach ($path in @($RunState.deployStage, $RunState.hooksPath, $RunState.clonePath)) {
    if (-not [string]::IsNullOrWhiteSpace($path) -and (Test-Path -LiteralPath $path)) {
      Remove-Item -LiteralPath $path -Recurse -Force -ErrorAction SilentlyContinue
      if (Test-Path -LiteralPath $path) {
        $RunState.leftovers += $path
      }
    }
  }
}
