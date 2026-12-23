#requires -version 5.1
<#
.SYNOPSIS
Capability-private presentation and normalization helpers.

.DESCRIPTION
Provides bounded helper functions loaded by the matching public capability
after repository bootstrap and trust validation complete.
#>



function ConvertTo-BooleanOrNull {
  [CmdletBinding()]
  param([object]$Value)

  if ($null -eq $Value) { return $null }

  if ($Value -is [bool]) { return [bool]$Value }

  $s = [string]$Value
  if ([string]::IsNullOrWhiteSpace($s)) { return $null }

  switch -Regex ($s.Trim()) {
    '^(true|1|yes|y)$'  { return $true }
    '^(false|0|no|n)$'  { return $false }
    default            { return $null }
  }
}

function Get-EfiBootPaths {
  [CmdletBinding()]
  param()

  $paths = New-Object 'System.Collections.Generic.List[string]'

  try {
    # Best-effort: EFI is often not mounted; we only see mounted FAT32 volumes with drive letters.
    $vols = Get-Volume -ErrorAction Stop
    foreach ($v in $vols) {
      if ($null -ne $v.DriveLetter -and $v.FileSystemType -eq 'FAT32') {
        $paths.Add(("{0}:\EFI\Microsoft\Boot" -f $v.DriveLetter)) | Out-Null
      }
    }
  } catch {
    Add-Finding -FindingList $script:Findings -Code 'AC-EFIVolumeEnumFailed' -Severity 'Low' -Message ("EFI volumes could not be checked: {0}" -f $_.Exception.Message)
  }

  return @($paths.ToArray())
}

function Add-AppControlScanFailure {
  param([string]$Path, [string]$Reason)
  if (@($script:Findings | Where-Object { $_.Code -eq 'AC-PolicyScanIncomplete' }).Count -gt 0) { return }
  Add-Finding -FindingList $script:Findings -Code 'AC-PolicyScanIncomplete' -Severity 'Medium' `
    -Message ("Policy folders could not be read completely (first: {0}): {1}" -f $Path, $Reason)
}

function Get-AppControlDirectoryFiles {
  param([string]$Path)
  try { return @(Get-ChildItem -LiteralPath $Path -File -ErrorAction Stop) }
  catch { Add-AppControlScanFailure -Path $Path -Reason $_.Exception.Message; return @() }
}
function Get-AppControlChildDirectories {
  param([string]$Path)
  try { return @(Get-ChildItem -LiteralPath $Path -Directory -ErrorAction Stop) }
  catch { Add-AppControlScanFailure -Path $Path -Reason $_.Exception.Message; return @() }
}

function Get-ChildItemDepthLimited {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)][string]$Path,
    [ValidateRange(0, 10)][int]$MaxDepth = 4
  )

  $results = New-Object 'System.Collections.Generic.List[object]'

  # BFS to implement depth limit (PS 5.1 has no -Depth on Get-ChildItem)
  $q = New-Object 'System.Collections.Generic.Queue[object]'
  $q.Enqueue([pscustomobject]@{ Dir = $Path; Depth = 0 })

  while ($q.Count -gt 0) {
    $node = $q.Dequeue()

    $files = @(Get-AppControlDirectoryFiles -Path $node.Dir)
    foreach ($f in $files) { $results.Add($f) | Out-Null }

    if ($node.Depth -ge $MaxDepth) { continue }

    $dirs = @(Get-AppControlChildDirectories -Path $node.Dir)
    foreach ($d in $dirs) {
      $q.Enqueue([pscustomobject]@{ Dir = $d.FullName; Depth = ($node.Depth + 1) })
    }
  }

  return @($results.ToArray())
}

function New-AppControlPolicyRecord {
  param($Item, [string]$Root)
  $metadata = Get-AppControlPolicyMetadata -Item $Item
  [pscustomobject]@{
    Path          = $Item.FullName
    Name          = $Item.Name
    Extension     = $Item.Extension
    Length        = [int64]$Item.Length
    LastWriteTime = $Item.LastWriteTime
    PolicyIdHint  = $metadata.PolicyId
    KindHint      = $metadata.Kind
    Root          = $Root
  }
}

function Get-PolicyFilesFromRoots {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)][string[]]$Roots,
    [ValidateRange(0, 10)][int]$MaxDepth = 4,
    [string[]]$Extensions,
    [ValidateRange(1, 20000)][int]$MaxFiles = 5000
  )

  $out = New-Object 'System.Collections.Generic.List[object]'
  # The roots overlap, so a file is counted once by its full path.
  $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)

  foreach ($root in ($Roots | Where-Object { $_ } | Sort-Object -Unique)) {
    if (-not (Test-Path -LiteralPath $root)) { continue }

    foreach ($i in @(Get-ChildItemDepthLimited -Path $root -MaxDepth $MaxDepth)) {
      if (-not (Test-AppControlPolicyFile -Item $i -AllowedExtensions $Extensions) -or -not $seen.Add($i.FullName)) { continue }
      if ($out.Count -ge $MaxFiles) {
        Add-Finding -FindingList $script:Findings -Code 'AC-PolicyScanTruncated' -Severity 'Medium' -Message ("Policy scan truncated at MaxPolicyFiles={0}." -f $MaxFiles)
        return @($out.ToArray())
      }
      $out.Add((New-AppControlPolicyRecord -Item $i -Root $root)) | Out-Null
    }
  }

  return @($out.ToArray())
}
function Get-AppControlPolicyExtensions {
  param([bool]$IncludeCip, [bool]$IncludeP7b, [bool]$IncludeXml)
  if ($IncludeCip) { '.cip' }
  if ($IncludeP7b) { '.p7b' }
  if ($IncludeXml) { '.xml' }
}
function Test-AppControlPolicyFile {
  param($Item, [string[]]$AllowedExtensions)
  if ($Item.Name -ieq 'SiPolicy.p7b') { return $true }
  return ($AllowedExtensions.Count -gt 0 -and $Item.Extension -in $AllowedExtensions)
}
function Get-AppControlPolicyMetadata {
  param($Item)
  $policyId = $null
  if ($Item.Name -match '^\{[0-9A-Fa-f-]{36}\}\.cip$') { $policyId = ($Item.Name -replace '\.cip$','') }
  elseif ($Item.BaseName -match '^\{[0-9A-Fa-f-]{36}\}$') { $policyId = $Item.BaseName }
  $kind = 'Unknown'
  if ($Item.Name -ieq 'SiPolicy.p7b') { $kind = 'SinglePolicyFormat' }
  elseif ($Item.Extension -ieq '.cip' -and $policyId) { $kind = 'MultiplePolicyFormat' }
  return [pscustomobject]@{ PolicyId = $policyId; Kind = $kind }
}

function Get-AppControlPolicyRoots {
  # Fixed local folders only: a config file must not send an elevated run to another path or share.
  param([bool]$IncludeEfiScan)

  $windowsRoot = [Environment]::GetFolderPath([Environment+SpecialFolder]::Windows)
  if ([string]::IsNullOrWhiteSpace($windowsRoot)) { throw 'Trusted Windows directory is unavailable.' }
  $codeIntegrity = "{0}\System32\CodeIntegrity" -f $windowsRoot.TrimEnd('\')
  "$codeIntegrity\CiPolicies\Active"
  $codeIntegrity
  "$codeIntegrity\CiPolicies"
  if ($IncludeEfiScan) { Get-EfiBootPaths }
}

function Get-AppControlEvents {
  param([string]$LogName, [object]$LogInfo)

  if (-not $LogInfo) { return }
  if (-not $LogInfo.IsEnabled) {
    Add-Finding -FindingList $script:Findings -Code 'AC-CILogDisabled' -Severity 'Info' -Message 'CI Operational log is disabled.'
    return
  }
  try {
    $startTime = (Get-Date).AddHours(-1 * $HoursBack)
    Get-WinEvent -FilterHashtable @{ LogName = $LogName; StartTime = $startTime } -MaxEvents $MaxEvents -ErrorAction Stop |
      Select-Object TimeCreated, Id, LevelDisplayName, ProviderName, Message |
      Sort-Object TimeCreated -Descending
  } catch {
    if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { return }
    Add-Finding -FindingList $script:Findings -Code 'AC-CILogReadFailed' -Severity 'Medium' -Message ("CI events could not be read: {0}" -f $_.Exception.Message)
  }
}

function Get-AppControlLogInfo {
  param([string]$LogName)
  try {
    Get-WinEvent -ListLog $LogName -ErrorAction Stop
  } catch {
    Add-Finding -FindingList $script:Findings -Code 'AC-CILogNotFoundOrNoAccess' -Severity 'Medium' -Message ("CI Operational log not available or no access: {0}" -f $_.Exception.Message)
  }
}

function Get-AppControlEnforcement {
  # Policy files and CI events also exist on unmanaged Windows; only the status says that a policy applies.
  try {
    $guard = Get-CimInstance -ClassName Win32_DeviceGuard -Namespace 'root\Microsoft\Windows\DeviceGuard' -ErrorAction Stop
    $userMode = Get-OptionalProperty -Object $guard -Name 'UsermodeCodeIntegrityPolicyEnforcementStatus'
    if ($null -eq $userMode) { throw 'Win32_DeviceGuard holds no user mode enforcement status.' }
    return [pscustomobject]@{ UserMode = [int]$userMode; KernelMode = (Get-OptionalProperty -Object $guard -Name 'CodeIntegrityPolicyEnforcementStatus') }
  } catch {
    Add-Finding -FindingList $script:Findings -Code 'AC-EnforcementStatusUnknown' -Severity 'Medium' `
      -Message ("Whether an App Control policy applies could not be checked: {0}" -f $_.Exception.Message)
    return $null
  }
}

function Add-AppControlEnforcementFinding {
  # UsermodeCodeIntegrityPolicyEnforcementStatus: 0 = off, 1 = audit, 2 = enforced.
  param([AllowNull()]$Enforcement)
  if ($null -eq $Enforcement) { return }
  if ($Enforcement.UserMode -eq 0) {
    Add-Finding -FindingList $script:Findings -Code 'AC-NotActive' -Severity 'Medium' -Message 'No App Control policy applies to programs. Every program can run.'
  } elseif ($Enforcement.UserMode -eq 1) {
    Add-Finding -FindingList $script:Findings -Code 'AC-AuditOnly' -Severity 'Medium' -Message 'The App Control policy only records programs (audit mode). It blocks nothing.'
  }
}

function Invoke-Capability43Audit {
  param([hashtable]$Config)

  $runningAsAdmin = Test-IsAdmin
  if (-not $runningAsAdmin) {
    Add-Finding -FindingList $script:Findings -Code 'AC-NotElevated' -Severity 'Info' -Message 'Not running elevated; log/file access may be incomplete.'
  }

  # 1) Code Integrity events
  $ciLog = 'Microsoft-Windows-CodeIntegrity/Operational'
  $logInfo = Get-AppControlLogInfo -LogName $ciLog
  $events = @(Get-AppControlEvents -LogName $ciLog -LogInfo $logInfo)

  # 2) Policy files
  $roots = @(Get-AppControlPolicyRoots -IncludeEfiScan $Config.IncludeEfiScan)
  $extensions = @(Get-AppControlPolicyExtensions -IncludeCip $Config.IncludeCipFiles -IncludeP7b $Config.IncludeP7bFiles -IncludeXml $Config.IncludeXmlFiles)
  $policyFiles = @(Get-PolicyFilesFromRoots -Roots $roots -MaxDepth $RecurseMaxDepth -Extensions $extensions -MaxFiles $MaxPolicyFiles)
  Add-AppControlPolicyFinding -PolicyFiles $policyFiles

  # 3) Indicators
  $enforcement = Get-AppControlEnforcement
  Add-AppControlEnforcementFinding -Enforcement $enforcement
  $indicators = [pscustomobject]@{
    CodeIntegrityLogName = $ciLog
    LookbackHours        = $HoursBack
    RunningAsAdmin       = $runningAsAdmin
    CILogEnabled         = if ($logInfo) { [bool]$logInfo.IsEnabled } else { $null }
    RecentCIEventsCount  = $events.Count
    PolicyFilesCount     = $policyFiles.Count
    LikelyActive         = if ($enforcement) { $enforcement.UserMode -gt 0 } else { $null }
    UserModeEnforcementStatus   = if ($enforcement) { $enforcement.UserMode } else { $null }
    KernelModeEnforcementStatus = if ($enforcement) { $enforcement.KernelMode } else { $null }
    ScannedRootsCount    = ($roots | Sort-Object -Unique | Measure-Object).Count
  }
  [pscustomobject]@{ Indicators = $indicators; PolicyFiles = $policyFiles; Events = $events }
}

function Add-AppControlPolicyFinding {
  param([object[]]$PolicyFiles)
  if ($PolicyFiles.Count -eq 0) {
    Add-Finding -FindingList $script:Findings -Code 'AC-NoPolicyFilesFound' -Severity 'Info' -Message 'No policy files found in scanned roots (deployment can still exist via other mechanisms).'
  } else {
    Add-Finding -FindingList $script:Findings -Code 'AC-PoliciesDetected' -Severity 'Info' -Message "Detected $($PolicyFiles.Count) App Control policy files." -Extra @{ Files = @($PolicyFiles | ForEach-Object { $_.Path }) }
  }
}
