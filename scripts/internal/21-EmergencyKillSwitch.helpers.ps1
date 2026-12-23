<#
.SYNOPSIS
Internal validation, locking, firewall, and rollback helpers for the kill switch.

.DESCRIPTION
Validates the fail-closed configuration and serializes remediation. The entry
script creates its run context and imports shared modules before dot-sourcing.
#>
function Test-JsonSignedInteger {
  param($Value)
  return ($Value -is [sbyte]) -or ($Value -is [int16]) -or ($Value -is [int32]) -or ($Value -is [int64])
}
function Test-JsonUnsignedInteger {
  param($Value)
  return ($Value -is [byte]) -or ($Value -is [uint16]) -or ($Value -is [uint32]) -or ($Value -is [uint64])
}
function Test-JsonInteger {
  param($Value)
  return (Test-JsonSignedInteger -Value $Value) -or (Test-JsonUnsignedInteger -Value $Value)
}
# Applies a closed schema and bounded values before configuration can influence the run.
function Assert-KillSwitchConfig {
  param([Parameter(Mandatory=$true)][AllowNull()]$Config)

  if ($Config -isnot [System.Management.Automation.PSCustomObject]) { throw 'Kill-switch configuration root must be an object.' }
  $seen = @{}
  foreach ($property in $Config.PSObject.Properties) {
    if ($seen.ContainsKey($property.Name)) { throw "Kill-switch configuration contains duplicate field '$($property.Name)'." }
    $seen[$property.Name] = $true
    Assert-KillSwitchConfigField -Property $property
  }
}

function Assert-KillSwitchConfigField {
  param($Property)

  $text = 'EventSource', 'EventLog', 'RegKey', 'RulePrefix', 'TaskName'
  $flags = 'IncludeUserInRegistry', 'DisableAdapters'
  $numbers = @{ EventId = 1, 65535; BreakGlassLocalPort = 1, 65535; AutoRollbackMinutes = 0, 1440 }
  if ($text -contains $Property.Name) { Assert-KillSwitchConfigText -Property $Property }
  elseif ($flags -contains $Property.Name) { if ($Property.Value -isnot [bool]) { throw "Kill-switch configuration field '$($Property.Name)' must be a boolean." } }
  elseif ($numbers.ContainsKey($Property.Name)) { Assert-KillSwitchConfigNumber -Property $Property -Range $numbers[$Property.Name] }
  elseif ($Property.Name -eq 'BreakGlassRemoteAddress') { Assert-KillSwitchAddressList -Value $Property.Value }
  else { throw "Kill-switch configuration contains unknown field '$($Property.Name)'." }
}

function Assert-KillSwitchConfigText {
  param($Property)
  if ($Property.Value -isnot [string] -or [string]::IsNullOrWhiteSpace($Property.Value) -or $Property.Value.Length -gt 256 -or $Property.Value -match '[\x00-\x1f]') {
    throw "Kill-switch configuration field '$($Property.Name)' must be a non-empty string of at most 256 characters without control characters."
  }
}

function Assert-KillSwitchConfigNumber {
  param($Property, [int[]]$Range)
  if (-not (Test-JsonInteger -Value $Property.Value) -or $Property.Value -lt $Range[0] -or $Property.Value -gt $Range[1]) {
    throw "Kill-switch configuration field '$($Property.Name)' must be an integer from $($Range[0]) through $($Range[1])."
  }
}

function Test-BreakGlassAddressEntryInvalid {
  param($Address)
  return [bool]((($Address -isnot [string]) -or ([string]::IsNullOrWhiteSpace($Address))) -or ($Address.Length -gt 128))
}

function Test-BreakGlassPrefixLengthInvalid {
  # Prefix 0 would mean every address, which is no isolation.
  param([string]$PrefixText, [System.Net.IPAddress]$Address)
  $prefixLength = 0
  $maximumPrefix = if ($Address.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) { 32 } else { 128 }
  return [bool](((-not [int]::TryParse($PrefixText,[ref]$prefixLength)) -or ($prefixLength -lt 1)) -or ($prefixLength -gt $maximumPrefix))
}

function Assert-KillSwitchAddressList {
  param([AllowNull()]$Value)

  if ($Value -is [string] -or $Value -isnot [System.Collections.IEnumerable]) { throw "'BreakGlassRemoteAddress' must be an array of IP addresses or CIDR ranges." }
  $addresses = @($Value)
  if ($addresses.Count -gt 64) { throw "'BreakGlassRemoteAddress' supports at most 64 entries." }
  foreach ($address in $addresses) { Assert-KillSwitchAddress -Address $address }
}

function Assert-KillSwitchAddress {
  param([AllowNull()]$Address)

  if (Test-BreakGlassAddressEntryInvalid -Address $Address) { throw 'Each BreakGlassRemoteAddress entry must be a non-empty string of at most 128 characters.' }
  $parts = $Address.Split('/')
  $parsed = $null
  if ($parts.Count -gt 2 -or $parts[0] -match '%' -or -not [System.Net.IPAddress]::TryParse($parts[0], [ref]$parsed)) { throw "BreakGlassRemoteAddress entry '$Address' is not an IP address or CIDR range." }
  if ($parts.Count -eq 2 -and (Test-BreakGlassPrefixLengthInvalid -PrefixText $parts[1] -Address $parsed)) { throw "BreakGlassRemoteAddress entry '$Address' has an invalid prefix length." }
}

function Assert-KillSwitchCommandLineOnly {
  # A file must not open the isolated host or shorten the isolation, and ignoring it could lock the operator out.
  param([AllowNull()]$Config)

  if ($null -eq $Config) { return }
  $set = @()
  if (@(Get-OptionalProperty -Object $Config -Name 'BreakGlassRemoteAddress' -Default @()).Count -gt 0) { $set += 'BreakGlassRemoteAddress' }
  if ((Get-OptionalProperty -Object $Config -Name 'BreakGlassLocalPort' -Default 3389) -ne 3389) { $set += 'BreakGlassLocalPort' }
  if ((Get-OptionalProperty -Object $Config -Name 'AutoRollbackMinutes' -Default 0) -ne 0) { $set += 'AutoRollbackMinutes' }
  if ($set.Count -gt 0) { throw "These settings are accepted on the command line only, not from a configuration file: $($set -join ', ')." }
}

function Test-KillSwitchRegKey {
  param([AllowNull()][string]$Path)
  return $Path -match '^HKLM:\\SOFTWARE\\KillSwitch(?:\\[A-Za-z0-9_-]{1,64}){1,4}$'
}
function Try-LoadConfigJson {
  param([string]$Path,[string]$Raw,[bool]$PathSupplied,[bool]$RawSupplied, [hashtable]$RunState)
  try {
    if ($PathSupplied -and $RawSupplied) { throw 'Specify only one of ConfigJsonPath or ConfigJsonRaw.' }
    if (-not $PathSupplied -and -not $RawSupplied) { return $null }
    $text = if ($RawSupplied) {
      Read-KillSwitchRawConfig -Raw $Raw
    } else {
      Read-KillSwitchFileConfig -Path $Path
    }
    $configObject = $text | ConvertFrom-Json -ErrorAction Stop
    Assert-KillSwitchConfig -Config $configObject
    Assert-KillSwitchCommandLineOnly -Config $configObject
    return $configObject
  } catch {
    $RunState.Run.JsonError = $_.Exception.Message
    return $null
  }
}
function Read-KillSwitchRawConfig {
  param([AllowNull()][string]$Raw)
  if ([string]::IsNullOrWhiteSpace($Raw)) { throw 'ConfigJsonRaw was supplied but is empty.' }
  if ([Text.Encoding]::UTF8.GetByteCount($Raw) -gt 65536) { throw 'ConfigJsonRaw exceeds the 64 KiB limit.' }
  return $Raw
}
function Read-KillSwitchFileConfig {
  param([AllowEmptyString()][string]$Path)
  $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
  if ($item.PSIsContainer) { throw 'ConfigJsonPath must identify a non-reparse file no larger than 64 KiB.' }
  if ($item.Length -gt 65536) { throw 'ConfigJsonPath must identify a non-reparse file no larger than 64 KiB.' }
  if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'ConfigJsonPath must identify a non-reparse file no larger than 64 KiB.' }
  $text = Get-BoundedUtf8FileContent -Path $item.FullName -MaximumBytes 65536
  if ([string]::IsNullOrWhiteSpace($text)) { throw 'ConfigJsonPath identifies an empty file.' }
  return $text
}
function Get-ConfigValue {
  param([object]$Config,[Parameter(Mandatory=$true)][string]$Name,[Parameter(Mandatory=$true)][object]$Default)
  if ($null -eq $Config) { return $Default }; $p = $Config.PSObject.Properties[$Name]; if ($null -eq $p) { return $Default }; if ($p.Value -is [string] -and -not $p.Value.Trim()) { return $Default }; return $p.Value
}
function Get-KillSwitchLockAcl {
  param([switch]$Directory)

  $administrators = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')
  $system = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-18')
  if ($Directory) {
    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $inheritance = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor
      [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
  } else {
    $acl = New-Object System.Security.AccessControl.FileSecurity
    $inheritance = [System.Security.AccessControl.InheritanceFlags]::None
  }
  $acl.SetOwner($administrators)
  $acl.SetAccessRuleProtection($true, $false)
  foreach ($sid in @($administrators, $system)) {
    [void]$acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
          $sid,
          [System.Security.AccessControl.FileSystemRights]::FullControl,
          $inheritance,
          [System.Security.AccessControl.PropagationFlags]::None,
          [System.Security.AccessControl.AccessControlType]::Allow)))
  }
  return $acl
}
function Read-KillSwitchLockAclState {
  param([hashtable]$AclState)
Assert-TrustedWindowsPathAcl -Path $AclState.Path -CheckAncestors | Out-Null
  $item = Get-Item -LiteralPath $AclState.Path -Force -ErrorAction Stop
  if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
    throw "Kill-switch lock path is a reparse point: $($AclState.Path)"
  }
  if ($AclState.IsDirectory -ne [bool]$item.PSIsContainer) {
    throw "Kill-switch lock path has an unexpected type: $($AclState.Path)"
  }

  $acl = Get-Acl -LiteralPath $item.FullName -ErrorAction Stop
  $administratorsSid = 'S-1-5-32-544'
  $systemSid = 'S-1-5-18'
  if ($acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value -ne $administratorsSid -or
      -not $acl.AreAccessRulesProtected) {
    throw "Kill-switch lock ACL is not protected and Administrators-owned: $($AclState.Path)"
  }
  $AclState.ExpectedSids = @($administratorsSid, $systemSid)
  $AclState.Rules = @($acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]) | Where-Object {
      $_.AccessControlType -eq [System.Security.AccessControl.AccessControlType]::Allow -and
      ($_.PropagationFlags -band [System.Security.AccessControl.PropagationFlags]::InheritOnly) -eq 0
    })
}

function Assert-KillSwitchLockAclRules {
  param([hashtable]$AclState)
if ($AclState.Rules.Count -ne 2 -or @($AclState.Rules | Where-Object {
        $_.IdentityReference.Value -notin $AclState.ExpectedSids -or
        -not $_.FileSystemRights.HasFlag([System.Security.AccessControl.FileSystemRights]::FullControl)
      }).Count -ne 0) {
    throw "Kill-switch lock ACL must grant FullControl only to SYSTEM and Administrators: $($AclState.Path)"
  }
}

function Assert-KillSwitchLockAcl {
  param(
    [Parameter(Mandatory)][string]$Path,
    [switch]$Directory
  )
  $aclState = @{
    Path = $Path
    IsDirectory = [bool]$Directory
  }
  . Read-KillSwitchLockAclState -AclState $aclState
  . Assert-KillSwitchLockAclRules -AclState $aclState
}
function Assert-KillSwitchLockParent {
  param([Parameter(Mandatory)][string]$Path)

  Assert-TrustedWindowsPathAcl -Path $Path -CheckAncestors | Out-Null
}
function Get-KillSwitchLockDirectory {
  $programData = [System.Environment]::GetFolderPath([System.Environment+SpecialFolder]::CommonApplicationData)
  if ([string]::IsNullOrWhiteSpace($programData)) {
    throw 'CommonApplicationData could not be resolved for the kill-switch lock.'
  }
  $programData = [System.IO.Path]::GetFullPath($programData)
  $volumeRoot = [System.IO.Path]::GetPathRoot($programData)
  if (Test-PathContainsReparsePoint -Path $programData -Root $volumeRoot) {
    throw "CommonApplicationData traverses a reparse point: $programData"
  }

  # Use a pre-existing Windows-managed parent, not a new user-creatable
  # ProgramData component. A standard user therefore cannot pre-create the
  # lock directory before an elevated remediation run.
  $trustedParent = Join-Path $programData 'Microsoft\Windows'
  if (-not (Test-Path -LiteralPath $trustedParent -PathType Container) -or
      (Test-PathContainsReparsePoint -Path $trustedParent -Root $programData)) {
    throw "Trusted Windows ProgramData parent is missing or unsafe: $trustedParent"
  }
  Assert-KillSwitchLockParent -Path $trustedParent
  $directory = Join-Path $trustedParent 'BaselineOpsForWindows-EmergencyKillSwitch'
  $security = Get-KillSwitchLockAcl -Directory
  if ($PSVersionTable.PSEdition -eq 'Desktop') {
    [void][System.IO.Directory]::CreateDirectory($directory, $security)
  } else {
    [void][System.IO.FileSystemAclExtensions]::CreateDirectory($security, $directory)
  }
  if (Test-PathContainsReparsePoint -Path $directory -Root $trustedParent) {
    throw "Kill-switch lock directory traverses a reparse point: $directory"
  }
  Assert-KillSwitchLockAcl -Path $directory -Directory
  return $directory
}
# Acquires an exclusive administrator-owned lock so concurrent isolation runs
# cannot capture conflicting rollback state or create overlapping rules.
function Enter-KillSwitchRemediationLock {
  [OutputType([System.IO.FileStream])]
  param([string]$LockDirectory)

  # The entry script is Windows-only. This branch keeps helper-level tests
  # portable without weakening the Windows privileged-path contract below.
  if ([System.Environment]::OSVersion.Platform -ne [System.PlatformID]::Win32NT) {
    return Open-PortableKillSwitchRemediationLock -LockDirectory $LockDirectory
  }
  if ([string]::IsNullOrWhiteSpace($LockDirectory)) {
    $LockDirectory = Get-KillSwitchLockDirectory
  }

  Assert-KillSwitchLockAcl -Path $LockDirectory -Directory
  $lockPath = Join-Path $LockDirectory 'remediation.lock'
  if (Test-Path -LiteralPath $lockPath) {
    Assert-KillSwitchLockAcl -Path $lockPath
  }
  return Open-WindowsKillSwitchRemediationLock -Path $lockPath
}
function Open-PortableKillSwitchRemediationLock {
  param([AllowEmptyString()][string]$LockDirectory)
  if ([string]::IsNullOrWhiteSpace($LockDirectory)) {
    $LockDirectory = Join-Path ([System.IO.Path]::GetTempPath()) 'baselineops-windows-emergency-kill-switch'
  }
  [void][System.IO.Directory]::CreateDirectory($LockDirectory)
  return [System.IO.File]::Open((Join-Path $LockDirectory 'remediation.lock'), [System.IO.FileMode]::OpenOrCreate, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None)
}
function Open-WindowsKillSwitchRemediationLock {
  param([string]$Path)
  $stream = $null
  try {
    $security = Get-KillSwitchLockAcl
    $fileInfo = New-Object System.IO.FileInfo($Path)
    if ($PSVersionTable.PSEdition -eq 'Desktop') {
      $stream = $fileInfo.Create([System.IO.FileMode]::OpenOrCreate,
        [System.Security.AccessControl.FileSystemRights]::ReadWrite,
        [System.IO.FileShare]::None, 4096, [System.IO.FileOptions]::WriteThrough, $security)
    } else {
      $stream = [System.IO.FileSystemAclExtensions]::Create($fileInfo, [System.IO.FileMode]::OpenOrCreate,
        [System.Security.AccessControl.FileSystemRights]::ReadWrite,
        [System.IO.FileShare]::None, 4096, [System.IO.FileOptions]::WriteThrough, $security)
    }
    Assert-KillSwitchLockAcl -Path $Path
    return $stream
  } catch {
    if ($null -ne $stream) { $stream.Dispose() }
    throw
  }
}
function Invoke-KillSwitchConsoleSummary {
  param([hashtable]$RunState)
  $RunState.Run.EndTime = Get-Date; $RunState.Run.Duration = New-TimeSpan -Start $RunState.Run.StartTime -End $RunState.Run.EndTime
  $summaryObj = [pscustomobject]@{ ComputerName = $RunState.Run.ComputerName; Timestamp = $RunState.Run.EndTime }
  Write-UiHeader -Text 'Kill Switch'
  Write-ConsoleSummary -Summary $summaryObj -Findings ([System.Collections.ArrayList]::new()) -CustomFields ([ordered]@{ User = $RunState.Run.User; IsAdmin = $RunState.Run.IsAdmin; Duration = $RunState.Run.Duration; 'JSON used' = $RunState.Run.JsonUsed; Reason = $RunState.Run.Effective.Reason; IsolationActive = [string]$RunState.Run.Outcome.IsolationActive; DisableAdapters = [string][bool]$RunState.Run.Effective.DisableAdapters; AutoRollbackMinutes = $RunState.Run.Effective.AutoRollbackMinutes })
  Write-UiLine ""; foreach ($name in @('RegistryWritten','FirewallProfileSet','RulesCreated','BreakGlassApplied','AdaptersDisabled','RollbackScheduled')) { Write-UiBool -Key $name -Value $RunState.Run.Actions[$name] }
  if ($RunState.Run.Actions.ConfirmDeclined) { Write-UiLine ""; Write-UiLine -Text "NOTE: One or more operations were declined in a Confirm prompt (No / No to All)." -Color Yellow }
  if ($RunState.Run.Errors.Count -gt 0) { Write-UiLine ""; Write-UiLine -Text 'Warnings/Errors:' -Color Yellow; foreach ($e in $RunState.Run.Errors) { Write-UiLine -Text ("- {0}" -f $e) -Color Yellow } }
}


function Add-RunError {
  param([string]$Message, [string]$Code = 'KS-Error', [hashtable]$RunState)
  [void]$RunState.Run.Errors.Add($Message)
  $null = Add-Finding -FindingList $RunState.Findings -Code $Code -Severity 'High' -Message $Message -TimeUtc
}

function Set-QuarantineFlag {
  param(
    [string]$RegKey,
    [string]$ReasonText,
    [bool]$IncludeUser
  , [hashtable]$RunState)

  try {
    # New-Item -Force would erase an existing key with everything below it.
    if (-not (Test-Path -LiteralPath $RegKey)) { New-Item -Path $RegKey -Force -ErrorAction Stop | Out-Null }
    Set-ItemProperty -LiteralPath $RegKey -Name 'Isolated' -Value 1 -Force -ErrorAction Stop
    Set-ItemProperty -LiteralPath $RegKey -Name 'Time'     -Value ((Get-Date).ToString('s')) -Force -ErrorAction Stop
    Set-ItemProperty -LiteralPath $RegKey -Name 'Reason'   -Value $ReasonText -Force -ErrorAction Stop
    if ($IncludeUser) {
      Set-ItemProperty -LiteralPath $RegKey -Name 'User' -Value $RunState.Run.User -Force -ErrorAction Stop
    }
    $RunState.Run.Actions.RegistryWritten = $true
  } catch {
    Add-RunError "Registry flag write failed: $($_.Exception.Message)" -Code 'KS-RegistryFlagFailed' -RunState $RunState
  }
}

. (Join-Path $PSScriptRoot '21-EmergencyKillSwitch.runtime.ps1')
. (Join-Path $PSScriptRoot '21-EmergencyKillSwitch.rollback.ps1')
. (Join-Path $PSScriptRoot '21-EmergencyKillSwitch.activation.ps1')
