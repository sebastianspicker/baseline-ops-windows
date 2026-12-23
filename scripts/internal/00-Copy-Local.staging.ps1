#requires -version 5.1
<#
.SYNOPSIS
  Provides private transactional deployment phases.
.DESCRIPTION
  Preserves validated source acquisition, protected destination boundaries, commit recovery, and cleanup. The public bootstrap validates and retains every private file until its functions are loaded.
#>

function Get-CopyLocalStagingRoot {
  [CmdletBinding()]
  [OutputType([string])]
  param()
  if ([Environment]::OSVersion.Platform -eq [System.PlatformID]::Win32NT) {
    $commonApplicationData = [Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData)
    if ([string]::IsNullOrWhiteSpace($commonApplicationData)) {
      throw 'The system CommonApplicationData directory could not be resolved for trusted staging.'
    }
    return (Join-Path $commonApplicationData 'BaselineOpsForWindows\CopyLocalStaging')
  }
  # Non-Windows hosts are used only for parser/Pester coverage of this Windows
  # deployment script. The Windows ACL policy below remains mandatory there.
  $temporaryRoot = [System.IO.Path]::GetTempPath()
  if (Test-Path -LiteralPath $temporaryRoot -PathType Container) {
    $temporaryRoot = (Resolve-Path -LiteralPath $temporaryRoot -ErrorAction Stop).ProviderPath
  }
  return (Join-Path $temporaryRoot 'baselineops-windows-copy-local-staging')
}
function Assert-CopyLocalStagingAclRules {
  [CmdletBinding()]
  param([Parameter(Mandatory)]$Acl)

  if (-not $Acl.AreAccessRulesProtected) {
    throw 'Trusted staging root ACL inheritance could not be disabled.'
  }
  # A pre-created directory keeps its creator as owner, and an owner can rewrite the DACL.
  $ownerSid = [string]$Acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
  if (@('S-1-5-18', 'S-1-5-32-544') -notcontains $ownerSid) {
    throw "Trusted staging root owner '$ownerSid' is not Administrators or SYSTEM."
  }
  $rules = @($Acl.GetAccessRules($true, $false, [System.Security.Principal.SecurityIdentifier]))
  $allowedSids = @('S-1-5-18', 'S-1-5-32-544')
  $unexpectedRule = @($rules | Where-Object {
      -not $_.AccessControlType.Equals([System.Security.AccessControl.AccessControlType]::Allow) -or
      -not $_.FileSystemRights.HasFlag([System.Security.AccessControl.FileSystemRights]::FullControl) -or
      $allowedSids -notcontains $_.IdentityReference.Value
    }).Count -ne 0
  if ($rules.Count -ne 2 -or $unexpectedRule) {
    throw 'Trusted staging root ACL is not restricted to Administrators and SYSTEM.'
  }
}

function Initialize-CopyLocalStagingRoot {
  # An existing folder with a wrong owner or access list is refused, not repaired.
  [CmdletBinding()]
  [OutputType([string])]
  param()
  $root = Get-CopyLocalStagingRoot
  $resolved = Initialize-ProtectedDirectory -Path $root -Base (Split-Path -Path (Split-Path -Path $root -Parent) -Parent)
  Assert-CopyLocalStagingTrust -StagingRoot $resolved
  return $resolved
}

function Assert-CopyLocalStagingTrust {
  # Repeated before every step that uses the clone, because a changed access list is inherited by new files.
  [CmdletBinding()]
  param([Parameter(Mandatory)][string]$StagingRoot, [string[]]$Path = @())
  if ([Environment]::OSVersion.Platform -ne [System.PlatformID]::Win32NT) {
    return
  }
  Assert-CopyLocalStagingAclRules -Acl (Get-Acl -LiteralPath $StagingRoot -ErrorAction Stop)
  foreach ($item in $Path) {
    Assert-CopyLocalAclObjectTrust -Acl (Get-Acl -LiteralPath $item -ErrorAction Stop) -Path $item -BoundaryLabel 'Clone'
  }
}

function Get-CopyLocalDestinationLockPath {
  [CmdletBinding()]
  [OutputType([string])]
  param(
    [Parameter(Mandatory)][string]$DestinationRoot,
    [Parameter(Mandatory)][string]$StagingRoot
  )
  $canonicalDestination = [System.IO.Path]::GetFullPath($DestinationRoot).TrimEnd(
    [System.IO.Path]::DirectorySeparatorChar,
    [System.IO.Path]::AltDirectorySeparatorChar)
  if ([Environment]::OSVersion.Platform -eq [System.PlatformID]::Win32NT) {
    $canonicalDestination = $canonicalDestination.ToUpperInvariant()
  }
  $sha256 = [System.Security.Cryptography.SHA256]::Create()
  try {
    $digest = $sha256.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($canonicalDestination))
  }
  finally {
    $sha256.Dispose()
  }
  $identity = -join @($digest | ForEach-Object { $_.ToString('x2') })
  return (Join-Path $StagingRoot ('.destination-{0}.lock' -f $identity))
}
function Enter-CopyLocalDestinationLock {
  [CmdletBinding()]
  [OutputType([System.IO.FileStream])]
  param(
    [Parameter(Mandatory)][string]$DestinationRoot,
    [Parameter(Mandatory)][string]$StagingRoot
  )
  $lockPath = Get-CopyLocalDestinationLockPath -DestinationRoot $DestinationRoot -StagingRoot $StagingRoot
  try {
    return [System.IO.File]::Open(
      $lockPath,
      [System.IO.FileMode]::OpenOrCreate,
      [System.IO.FileAccess]::ReadWrite,
      [System.IO.FileShare]::None)
  }
  catch {
    throw 'Another CopyLocal deployment is already active for this destination; no deployment changes were made.'
  }
}
