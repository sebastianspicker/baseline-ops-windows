<#
.SYNOPSIS
Transcript folder protection for script 31.

.DESCRIPTION
Transcripts hold everything that was typed, also by administrators. Users may create and write their own files but not
read the files of others. An existing folder is kept only when its owner and access list, and those of the folders in
it, allow no more than that; it is never repaired, because whoever prepared it may still hold an open handle.

PowerShell writes to a folder per day, which the first user of the day creates and owns. The entry for OWNER RIGHTS
keeps that user from opening it for others. Preparing a later day with a link to another place cannot be prevented,
so every run checks the existing folders again.
#>

# PowerShell completes any other path itself, with the current drive or the documents folder of each user.
function Test-TranscriptFullPath {
  param([Parameter(Mandatory)][string]$Path)
  return ($Path -match '^([A-Za-z]:[\\/]|[\\/]{2}[^\\/?.])' -and $Path -notmatch '[<>"|?*\x00-\x1f]')
}

function Test-LocalTranscriptPath {
  param([Parameter(Mandatory)][string]$Path)
  return $Path -notmatch '^[\\/]{2}'
}

# Rights that an untrusted identity may hold. Listing a folder is harmless, reading a file is not.
function Test-TranscriptAclRule {
  param([Parameter(Mandatory)]$Rule)

  # SYSTEM, Administrators, TrustedInstaller, and CREATOR OWNER, which only grants the own files.
  $trusted = @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464', 'S-1-3-0')
  if ([string]$Rule.AccessControlType -ne 'Allow' -or $trusted -contains [string]$Rule.IdentityReference.Value) { return $true }
  $rights = [System.Security.AccessControl.FileSystemRights]
  $allowed = [int]($rights::ReadData -bor $rights::CreateFiles -bor $rights::AppendData -bor $rights::ReadExtendedAttributes -bor
    $rights::WriteExtendedAttributes -bor $rights::Traverse -bor $rights::ReadAttributes -bor $rights::WriteAttributes -bor
    $rights::ReadPermissions -bor $rights::Synchronize)
  if (([int]$Rule.InheritanceFlags -band [int][System.Security.AccessControl.InheritanceFlags]::ObjectInherit) -ne 0) {
    $allowed = $allowed -band (-bnot [int]$rights::ReadData)
  }
  return (([int]$Rule.FileSystemRights -band (-bnot $allowed)) -eq 0)
}

# Without an entry for OWNER RIGHTS, whoever creates a folder may change its access list.
function Test-TranscriptOwnerLimited {
  param([Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Rules)

  $container = [int][System.Security.AccessControl.InheritanceFlags]::ContainerInherit
  return (@($Rules | Where-Object { [string]$_.IdentityReference.Value -eq 'S-1-3-4' -and ([int]$_.InheritanceFlags -band $container) -ne 0 }).Count -gt 0)
}

function Test-TranscriptDirectorySafe {
  param([Parameter(Mandatory)][string]$Path)

  if (-not (Test-TranscriptFolderSafe -Path $Path -TrustedOwner)) { return $false }
  foreach ($child in @(Get-ChildItem -LiteralPath $Path -Directory -Force -ErrorAction Stop)) {
    if (-not (Test-TranscriptFolderSafe -Path $child.FullName)) { return $false }
  }
  return $true
}

function Test-TranscriptFolderSafe {
  param([Parameter(Mandatory)][string]$Path, [switch]$TrustedOwner)

  $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
  if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { return $false }
  $acl = Get-Acl -LiteralPath $Path -ErrorAction Stop
  $owner = [string]$acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value
  if ($TrustedOwner -and @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464') -notcontains $owner) { return $false }
  $rules = @($acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))
  if (-not (Test-TranscriptOwnerLimited -Rules $rules)) { return $false }
  return (@($rules | Where-Object { -not (Test-TranscriptAclRule -Rule $_) }).Count -eq 0)
}

function Add-TranscriptDirectoryFinding {
  param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[object]]$Findings)

  if (-not (Test-LocalTranscriptPath -Path $Path)) {
    Add-Finding -FindingList $Findings -Code 'PSLOG-TranscriptDirOnNetwork' -Severity 'Info' -Message "Transcript folder '$Path' is on the network; its access list was not checked."
    return
  }
  try {
    if (-not (Test-Path -LiteralPath $Path)) {
      Add-Finding -FindingList $Findings -Code 'PSLOG-TranscriptDirMissing' -Severity 'Medium' -Message "Transcript folder '$Path' does not exist; PowerShell would create it readable for all users."
    } elseif (-not (Test-TranscriptDirectorySafe -Path $Path)) {
      Add-Finding -FindingList $Findings -Code 'PSLOG-TranscriptDirUnsafe' -Severity 'High' -Message "Transcript folder '$Path' or a folder in it is less protected than one that this script creates, so others may read transcripts. Check the content, remove it, and run again."
    }
  } catch {
    Add-Finding -FindingList $Findings -Code 'PSLOG-TranscriptDirNotChecked' -Severity 'High' -Message ("Transcript folder '$Path' could not be checked: {0}" -f $_.Exception.Message)
  }
}

# Administrators and SYSTEM: full. Users: create folders and files, write and read their own.
function Get-TranscriptDirectorySecurity {
  $security = New-Object System.Security.AccessControl.DirectorySecurity
  $security.SetOwner((New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')))
  $security.SetAccessRuleProtection($true, $false)
  $rules = @(
    @('S-1-5-32-544', 'FullControl', 'ContainerInherit, ObjectInherit', 'None'),
    @('S-1-5-18', 'FullControl', 'ContainerInherit, ObjectInherit', 'None'),
    @('S-1-5-32-545', 'CreateFiles, AppendData, Traverse, ReadAttributes, Synchronize', 'ContainerInherit', 'None'),
    @('S-1-3-0', 'Read, Write, Synchronize', 'ObjectInherit', 'InheritOnly'),
    @('S-1-3-4', 'ReadPermissions', 'ContainerInherit', 'None')
  )
  foreach ($rule in $rules) {
    [void]$security.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule((New-Object System.Security.Principal.SecurityIdentifier($rule[0])),
          [System.Security.AccessControl.FileSystemRights]$rule[1], [System.Security.AccessControl.InheritanceFlags]$rule[2],
          [System.Security.AccessControl.PropagationFlags]$rule[3], [System.Security.AccessControl.AccessControlType]::Allow)))
  }
  return $security
}

# The protection is part of the creation, so there is no moment without it.
function New-TranscriptDirectory {
  param([Parameter(Mandatory)][string]$Path)

  if ([System.Environment]::OSVersion.Platform -ne [System.PlatformID]::Win32NT) { [void][System.IO.Directory]::CreateDirectory($Path); return }
  $security = Get-TranscriptDirectorySecurity
  if ($PSVersionTable.PSEdition -eq 'Desktop') { [void][System.IO.Directory]::CreateDirectory($Path, $security) }
  else { [void][System.IO.FileSystemAclExtensions]::CreateDirectory($security, $Path) }
}

# Returns $true when transcripts may be written to the folder.
function Initialize-TranscriptDirectory {
  param(
    [Parameter(Mandatory)][string]$Path,
    [Parameter(Mandatory)]$Cmdlet,
    [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[object]]$Findings
  )

  if (-not (Test-LocalTranscriptPath -Path $Path)) { return $true }
  try {
    if (-not (Test-Path -LiteralPath $Path)) {
      if (-not $Cmdlet.ShouldProcess($Path, 'Create transcript folder (administrators full, users write only)')) { return $false }
      New-TranscriptDirectory -Path $Path
    }
    if (Test-TranscriptDirectorySafe -Path $Path) { return $true }
    $reason = 'it or a folder in it is less protected than one that this script creates, so others may read transcripts; check the content, remove it, and run again'
  } catch {
    $reason = $_.Exception.Message
  }
  Add-Finding -FindingList $Findings -Code 'PSLOG-TranscriptDirRefused' -Severity 'High' -Message "Transcription was not configured. Transcript folder '$Path': $reason."
  return $false
}
