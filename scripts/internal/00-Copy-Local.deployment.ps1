#requires -version 5.1
<#
.SYNOPSIS
  Provides private transactional deployment phases.
.DESCRIPTION
  Preserves validated source acquisition, protected destination boundaries, commit recovery, and cleanup. The public bootstrap validates and retains every private file until its functions are loaded.
#>

function Initialize-CopyLocalDeployment {
  param($RunState)
  if ([string]::IsNullOrWhiteSpace($RunState.RepoRef)) {
    throw 'RepoRef is required and must be the full commit identifier from authenticated release provenance.'
  }
  # Reject an unsafe existing destination before creating staging or changing any
  # destination ACL. This is repeated under the destination lock below.
  if (Test-Path -LiteralPath $RunState.DestinationRoot) {
    [void](Resolve-CopyLocalDestinationBoundary -DestinationRoot $RunState.DestinationRoot)
    Assert-CopyLocalReplaceableDestination -DestinationRoot $RunState.DestinationRoot
  }
  else {
    [void](Assert-CopyLocalDestinationParent -DestinationRoot $RunState.DestinationRoot)
  }
  Assert-CopyLocalCloneArgument -RepoPath $RunState.RepoPath -StagingRoot (Get-CopyLocalStagingRoot)
  $RunState.stagingRoot = Initialize-CopyLocalStagingRoot
  $RunState.destinationLock = Enter-CopyLocalDestinationLock -DestinationRoot $RunState.DestinationRoot -StagingRoot $RunState.stagingRoot
  # RepoPath is claimed for cleanup only under the lock, and is validated before
  # the destination is created or its ACL changes.
  Resolve-CopyLocalClonePath -RunState $RunState
  if (-not (Test-Path -LiteralPath $RunState.DestinationRoot)) {
    Initialize-CopyLocalDestinationRoot -DestinationRoot $RunState.DestinationRoot `
      -CreatedPaths $RunState.destinationCreatedPaths -Confirm:$false
  }
  $RunState.destinationResolved = Resolve-CopyLocalDestinationBoundary -DestinationRoot $RunState.DestinationRoot
  $RunState.destinationVolume = [System.IO.Path]::GetPathRoot($RunState.destinationResolved)
  Protect-CopyLocalDestinationAcl -Path $RunState.destinationResolved

}

# Replaces existing scripts/ and lib/ only in a destination that already holds a
# BaselineOps kit, so a mistyped DestinationRoot cannot lose unrelated folders.
# Every release ships scripts/00-Run-Local.ps1.
function Assert-CopyLocalReplaceableDestination {
  param([Parameter(Mandatory)][string]$DestinationRoot)
  $existing = @(@('scripts', 'lib') | Where-Object { Test-Path -LiteralPath (Join-Path $DestinationRoot $_) })
  if ($existing.Count -eq 0) {
    return
  }
  $marker = Join-Path (Join-Path $DestinationRoot 'scripts') '00-Run-Local.ps1'
  if (-not (Test-Path -LiteralPath $marker -PathType Leaf)) {
    throw ("DestinationRoot already contains {0} but no BaselineOps kit (scripts\00-Run-Local.ps1); refusing to replace it." -f ($existing -join ' and '))
  }

}

function Copy-CopyLocalDeploymentStage {
  param($RunState)
  # Stage inside the protected destination so each swap is a same-volume rename;
  # a cross-volume Move-Item would copy and delete and could fail halfway.
  $RunState.deployStage = Join-Path $RunState.destinationResolved ('.deploy-{0}' -f [guid]::NewGuid().ToString('N'))
  [void][System.IO.Directory]::CreateDirectory($RunState.deployStage)
  Copy-Item -LiteralPath $RunState.sourceScripts -Destination $RunState.deployStage -Recurse -Force
  Copy-Item -LiteralPath $RunState.sourceLib -Destination $RunState.deployStage -Recurse -Force
  Assert-CopyLocalStagedTree -Source $RunState.sourceScripts -Staged (Join-Path $RunState.deployStage 'scripts')
  Assert-CopyLocalStagedTree -Source $RunState.sourceLib -Staged (Join-Path $RunState.deployStage 'lib')

}

# Relative path -> SHA-256 of every file below a folder.
function Get-CopyLocalTreeHash {
  param([Parameter(Mandatory)][string]$Path)
  $root = (Resolve-Path -LiteralPath $Path -ErrorAction Stop).ProviderPath
  $hashes = @{}
  foreach ($file in @(Get-ChildItem -LiteralPath $root -Recurse -File -Force -ErrorAction Stop)) {
    $hashes[$file.FullName.Substring($root.Length)] = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256 -ErrorAction Stop).Hash
  }
  return $hashes
}

# The copy is what gets installed: it must equal the checked commit, and no file in it may be
# writable for others (a folder can pass on access entries only to the files created in it).
function Assert-CopyLocalStagedTree {
  param([Parameter(Mandatory)][string]$Source, [Parameter(Mandatory)][string]$Staged)
  $expected = Get-CopyLocalTreeHash -Path $Source
  $copied = Get-CopyLocalTreeHash -Path $Staged
  if ($copied.Count -ne $expected.Count -or @($expected.Keys | Where-Object { $copied[$_] -ne $expected[$_] }).Count -gt 0) {
    throw "The copy in '$Staged' differs from the checked commit; nothing was installed."
  }
  foreach ($item in @(Get-ChildItem -LiteralPath $Staged -Recurse -Force -ErrorAction Stop)) {
    Assert-CopyLocalDestinationAclTrust -Path $item.FullName
  }
}

function Assert-CopyLocalCommitBoundary {
  param($RunState)
  # Revalidate the destination boundary immediately before the commit. The
  # destination lock serializes cooperating CopyLocal processes; the ACL and
  # reparse checks reject changes by identities outside the trusted writer set.
  if (Test-PathContainsReparsePoint -Path $RunState.destinationResolved -Root $RunState.destinationVolume) {
    throw 'DestinationRoot or one of its ancestors became a reparse point before deployment.'
  }
  Assert-CopyLocalDestinationAclTrust -Path $RunState.destinationResolved -RequireProtected
  Assert-CopyLocalReplaceableDestination -DestinationRoot $RunState.destinationResolved
  foreach ($name in @('scripts', 'lib')) {
    $deploymentTarget = Join-Path $RunState.destinationResolved $name
    if (-not (Test-Path -LiteralPath $deploymentTarget)) {
      continue
    }
    if (Test-PathContainsReparsePoint -Path $deploymentTarget -Root $RunState.destinationResolved) {
      throw "Existing deployment target '$name' became a reparse point before deployment."
    }
    Assert-CopyLocalDestinationAclTrust -Path $deploymentTarget
  }

}

function Invoke-CopyLocalDeploymentSwap {
  param($RunState)
  $RunState.swaps = New-Object System.Collections.Generic.List[object]
  try {
    Invoke-CopyLocalSwapOrRollback -RunState $RunState
  }
  catch {
    if ($RunState.rollbackResidue.Count -gt 0) {
      throw [System.InvalidOperationException]::new(
        ("Deployment swap failed: {0} Rollback residue was retained; inspect the terminal result RollbackResidue data." -f $_.Exception.Message),
        $_.Exception)
    }
    throw
  }
}

function Invoke-CopyLocalSwapOrRollback {
  param($RunState)
  $completed = $false
  try {
    foreach ($name in @('scripts', 'lib')) {
      $target = Join-Path $RunState.destinationResolved $name
      $incoming = Join-Path $RunState.deployStage $name
      $backup = Join-Path $RunState.destinationResolved ('.{0}.previous-{1}' -f $name, [guid]::NewGuid().ToString('N'))
      $hadExisting = Test-Path -LiteralPath $target
      # Recorded before the first rename, so that no interruption leaves a move without a record.
      [void]$RunState.swaps.Add([pscustomobject]@{ Target = $target
          Backup = $backup
          HadExisting = $hadExisting
          Installed = $false
        })
      if ($hadExisting) {
        Move-Item -LiteralPath $target -Destination $backup -ErrorAction Stop
      }
      # Set before the rename: from here on, whatever stands at the target is the new version.
      $RunState.swaps[$RunState.swaps.Count - 1].Installed = $true
      Move-Item -LiteralPath $incoming -Destination $target -ErrorAction Stop
    }
    Assert-CopyLocalCommittedDeployment -RunState $RunState
    $completed = $true
  }
  finally {
    # Ctrl+C runs no catch block, only this one.
    if (-not $completed) {
      $RunState.rollbackResidue = @(Restore-CopyLocalDeploymentSwaps -Swaps $RunState.swaps)
    }
  }
}

function Complete-CopyLocalDeployment {
  param($RunState)
  $RunState.deploymentCommitted = $true
  $RunState.backupResidue = @(Remove-CopyLocalCommittedBackup -Swaps $RunState.swaps)
  $RunState.findings = @()
  $RunState.resultToken = 'OK'
  if ($RunState.backupResidue.Count -gt 0) {
    $RunState.resultToken = if ($RunState.Strict) { 'FAIL' } else { 'WARN' }
    $RunState.findings = @([pscustomobject]@{
        Code = 'COPY-LOCAL-BACKUP-CLEANUP-RESIDUE'
        Severity = 'Medium'
        Message = 'Deployment committed successfully, but one or more previous-version backup directories could not be removed.'
        Data = [pscustomobject]@{ Residue = $RunState.backupResidue }
      })
  }

}

function Assert-CopyLocalCommittedDeployment {
  param($RunState)
  foreach ($name in @('scripts', 'lib')) {
    $target = Join-Path $RunState.destinationResolved $name
    if (-not (Test-Path -LiteralPath $target -PathType Container)) {
      throw "Committed deployment target '$name' is missing."
    }
    if (Test-PathContainsReparsePoint -Path $target -Root $RunState.destinationResolved) {
      throw "Committed deployment target '$name' contains a reparse point."
    }
    Protect-CopyLocalDestinationAcl -Path $target
  }
  Assert-CopyLocalDestinationAclTrust -Path $RunState.destinationResolved -RequireProtected
  Assert-CopyLocalAncestorChainTrust -Path $RunState.destinationResolved -BoundaryLabel 'Destination'
}
