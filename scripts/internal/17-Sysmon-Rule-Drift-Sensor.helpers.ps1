#requires -version 5.1
<#
.SYNOPSIS
Internal state, event-query, and remediation helpers for the Sysmon sensor.

.DESCRIPTION
Validates persisted sensor state, performs bounded event queries, classifies
rule drift, and launches remediation through a locked execution closure. The
entry script establishes modules and strict mode before loading these helpers.
#>

function Get-StatusColor {
  param([string]$Status)
  switch ($Status) {
    'OK'                 { 'Green'; break }
    'ANOMALIES_DETECTED' { 'Yellow'; break }
    'CHANNEL_UNAVAILABLE'{ 'Red'; break }
    'ERROR'              { 'Red'; break }
    default              { 'Yellow'; break }
  }
}
function Get-RuleStatusColor {
  param([string]$Status)
  switch ($Status) {
    'OK'         { 'Green'; break }
    'HARDZERO'   { 'Red'; break }
    'LOW'        { 'Yellow'; break }
    'DRIFT_DOWN' { 'Yellow'; break }
    'SURGE'      { 'Yellow'; break }
    default      { 'Yellow'; break }
  }
}
# -----------------------------
# Utility: File IO (safe)
# -----------------------------
# Rejects sensor state writable by untrusted identities so baseline values
# cannot be manipulated to hide event-rate drift.
function Assert-TrustedStateAcl {
  param([Parameter(Mandatory)][string]$Path)
  if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) { return }
  $acl = Get-Acl -LiteralPath $Path -ErrorAction Stop
  $trustedSids = @('S-1-5-18','S-1-5-32-544')
  $ownerSid = ConvertTo-TrustedStateSidValue -IdentityReference $acl.Owner
  if ($trustedSids -notcontains $ownerSid) { throw "Sysmon state path '$Path' has an untrusted owner SID '$ownerSid'." }
  if (-not $acl.AreAccessRulesProtected) { throw "Sysmon state path '$Path' must use a protected ACL." }
  $writeMask = [Security.AccessControl.FileSystemRights]::WriteData -bor [Security.AccessControl.FileSystemRights]::AppendData -bor [Security.AccessControl.FileSystemRights]::WriteExtendedAttributes -bor [Security.AccessControl.FileSystemRights]::WriteAttributes -bor [Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor [Security.AccessControl.FileSystemRights]::Delete -bor [Security.AccessControl.FileSystemRights]::ChangePermissions -bor [Security.AccessControl.FileSystemRights]::TakeOwnership
  foreach ($accessRule in @($acl.Access)) {
    Assert-TrustedStateAccessRule -AccessRule $accessRule -TrustedSids $trustedSids -WriteMask $writeMask -Path $Path
  }
}
function Assert-TrustedStateAccessRule {
  param($AccessRule, [string[]]$TrustedSids, $WriteMask, [string]$Path)
  if ($AccessRule.AccessControlType -ne [Security.AccessControl.AccessControlType]::Allow) { return }
  if (($AccessRule.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly) -ne 0) { return }
  if (([int64]$AccessRule.FileSystemRights -band [int64]$WriteMask) -eq 0) { return }
  $sid = ConvertTo-TrustedStateSidValue -IdentityReference $AccessRule.IdentityReference
  if ($TrustedSids -notcontains $sid) { throw "Sysmon state path '$Path' grants write access to untrusted SID '$sid'." }
}
function New-TrustedStateAcl {
  param([switch]$Directory)
  $administrators = New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544'); $system = New-Object Security.Principal.SecurityIdentifier('S-1-5-18')
  if ($Directory) { $acl = New-Object Security.AccessControl.DirectorySecurity; $inheritance = [Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [Security.AccessControl.InheritanceFlags]::ObjectInherit }
  else { $acl = New-Object Security.AccessControl.FileSecurity; $inheritance = [Security.AccessControl.InheritanceFlags]::None }
  $acl.SetOwner($administrators); $acl.SetAccessRuleProtection($true, $false)
  foreach ($sid in @($administrators,$system)) { $rule = New-Object Security.AccessControl.FileSystemAccessRule($sid,[Security.AccessControl.FileSystemRights]::FullControl,$inheritance,[Security.AccessControl.PropagationFlags]::None,[Security.AccessControl.AccessControlType]::Allow); [void]$acl.AddAccessRule($rule) }
  return $acl
}
function New-TrustedStateDirectory {
  param([Parameter(Mandatory)][string]$Path)
  if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) { return [IO.Directory]::CreateDirectory($Path) }
  $security = New-TrustedStateAcl -Directory
  if ($PSVersionTable.PSEdition -eq 'Desktop') { return [IO.Directory]::CreateDirectory($Path,$security) }
  return [IO.FileSystemAclExtensions]::CreateDirectory($security,$Path)
}
function Open-TrustedStateFile {
  param([Parameter(Mandatory)][string]$Path,[Parameter(Mandatory)][IO.FileMode]$Mode,[Parameter(Mandatory)][IO.FileShare]$Share)
  if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) { return [IO.File]::Open($Path,$Mode,[IO.FileAccess]::ReadWrite,$Share) }
  $security = New-TrustedStateAcl
  $rights = [Security.AccessControl.FileSystemRights]::Read -bor [Security.AccessControl.FileSystemRights]::Write
  $fileInfo = New-Object IO.FileInfo($Path)
  if ($PSVersionTable.PSEdition -eq 'Desktop') { return $fileInfo.Create($Mode,$rights,$Share,4096,[IO.FileOptions]::WriteThrough,$security) }
  return [IO.FileSystemAclExtensions]::Create($fileInfo,$Mode,$rights,$Share,4096,[IO.FileOptions]::WriteThrough,$security)
}
function Get-SysmonStatePath {
  param([string]$RequestedPath,[Parameter(Mandatory)][string]$FileName)
  $root = Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData)) 'BaselineOpsForWindows\Sysmon'
  $expected = Join-Path $root $FileName
  if ($RequestedPath -and -not [string]::Equals([IO.Path]::GetFullPath($RequestedPath), [IO.Path]::GetFullPath($expected), [StringComparison]::OrdinalIgnoreCase)) { throw 'StatePath is fixed to the admin-owned CommonApplicationData Sysmon state directory.' }
  foreach ($part in @((Split-Path -Parent $root),$root)) {
    if (Test-Path -LiteralPath $part) { $item = Get-Item -LiteralPath $part -Force -ErrorAction Stop; if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Sysmon state path must not contain reparse points.' }; Assert-TrustedStateAcl -Path $item.FullName }
  }
  return $expected
}
function Initialize-SysmonStateDirectory([string]$directory) {
  $commonData = [Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData)
  if ([string]::IsNullOrWhiteSpace($commonData) -or -not (Test-PathUnderRoot -Path $directory -Root $commonData)) { throw 'Sysmon state directory is outside CommonApplicationData.' }
  $current = [IO.Path]::GetFullPath($commonData)
  $relative = [IO.Path]::GetFullPath($directory).Substring($current.TrimEnd([IO.Path]::DirectorySeparatorChar).Length).TrimStart([IO.Path]::DirectorySeparatorChar)
  foreach ($segment in @($relative -split '[/\\]' | Where-Object { $_ })) { $current = Join-Path $current $segment; if (Test-Path -LiteralPath $current) { $item = Get-Item -LiteralPath $current -Force -ErrorAction Stop; if (-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Sysmon state directory contains an unsafe path component.' }; Assert-TrustedStateAcl -Path $item.FullName } else { [void](New-TrustedStateDirectory -Path $current) }; Assert-TrustedStateAcl -Path $current }
}
# Enforces a closed, bounded state schema before persisted baseline data is used
# for anomaly calculations.
function Assert-SysmonSensorStateSchemaSection01 {
  param([hashtable]$RunState)
$fields = @('Version','HostName','Timestamp','WindowHours','Alpha','Baseline','ConfigChanged','CatalogSource')
  if ($RunState.State -isnot [pscustomobject] -or @($RunState.State.PSObject.Properties | ForEach-Object { $_.Name }).Count -ne $fields.Count -or @($RunState.State.PSObject.Properties | ForEach-Object { $_.Name } | Where-Object { $fields -notcontains $_ }).Count -gt 0) { throw 'Sysmon sensor state has missing or unsupported fields.' }
}

function Assert-SysmonSensorStateSchemaSection02 {
  param([hashtable]$RunState)
if (($RunState.State.Version -isnot [int] -and $RunState.State.Version -isnot [long]) -or [int64]$RunState.State.Version -ne 1) { throw 'Sysmon sensor state Version is unsupported.' }
}

function Assert-SysmonSensorStateTimestamp {
  param($Timestamp)
  # PowerShell 7 turns the ISO time of the file into a DateTime.
  if ($Timestamp -isnot [datetime] -and ($Timestamp -isnot [string] -or $Timestamp.Length -gt 64)) { throw 'Sysmon sensor state contains an invalid bounded string.' }
}

function Assert-SysmonSensorStateSchemaSection03 {
  param([hashtable]$RunState)
  Assert-SysmonSensorStateTimestamp -Timestamp $RunState.State.Timestamp
  if ($RunState.State.HostName -isnot [string] -or $RunState.State.HostName.Length -gt 256 -or $RunState.State.CatalogSource -isnot [string] -or $RunState.State.CatalogSource.Length -gt 4096) { throw 'Sysmon sensor state contains an invalid bounded string.' }
}

function Assert-SysmonSensorStateSchemaSection04 {
  param([hashtable]$RunState)
if (($RunState.State.WindowHours -isnot [int] -and $RunState.State.WindowHours -isnot [long]) -or [int64]$RunState.State.WindowHours -lt 1 -or [int64]$RunState.State.WindowHours -gt 168) { throw 'Sysmon sensor state WindowHours is invalid.' }
}

function Test-SysmonNumericValue {
  param($Value)
  return [bool](($Value -is [double]) -or ($Value -is [decimal]) -or ($Value -is [int]) -or ($Value -is [long]))
}

function Assert-SysmonSensorStateSchemaSection05 {
  param([hashtable]$RunState)
if ((-not (Test-SysmonNumericValue -Value $RunState.State.Alpha)) -or [double]::IsNaN([double]$RunState.State.Alpha) -or [double]::IsInfinity([double]$RunState.State.Alpha) -or [double]$RunState.State.Alpha -lt 0.01 -or [double]$RunState.State.Alpha -gt 1.0) { throw 'Sysmon sensor state Alpha is invalid.' }
}

function Assert-SysmonSensorStateSchemaSection06 {
  param([hashtable]$RunState)
if ($RunState.State.ConfigChanged -isnot [bool] -or $RunState.State.Baseline -isnot [pscustomobject] -or @($RunState.State.Baseline.PSObject.Properties).Count -gt 128) { throw 'Sysmon sensor state baseline or ConfigChanged field is invalid.' }
}

function Test-SysmonBaselineEntry {
  param($Entry)
  if ($Entry.Name -notmatch '^[1-9][0-9]{0,4}$') { return $false }
  if ([int]$Entry.Name -gt 65535) { return $false }
  $supportedTypes = @([double], [decimal], [int], [long])
  if ($supportedTypes -notcontains $Entry.Value.GetType()) { return $false }
  $value = [double]$Entry.Value
  if ($value -lt 0) { return $false }
  if ($value -gt 1000000000) { return $false }
  if ([double]::IsNaN($value)) { return $false }
  return (-not [double]::IsInfinity($value))
}
function Assert-SysmonSensorStateSchemaSection07 {
  param([hashtable]$RunState)
  foreach ($entry in @($RunState.State.Baseline.PSObject.Properties)) {
    if (-not (Test-SysmonBaselineEntry -Entry $entry)) { throw 'Sysmon sensor state Baseline contains an invalid key or value.' }
  }
}

function Assert-SysmonSensorStateSchema {
  param([Parameter(Mandatory)]$State, [hashtable]$RunState)
  $RunState.State = $State
    . Assert-SysmonSensorStateSchemaSection01 -RunState $RunState
    . Assert-SysmonSensorStateSchemaSection02 -RunState $RunState
    . Assert-SysmonSensorStateSchemaSection03 -RunState $RunState
    . Assert-SysmonSensorStateSchemaSection04 -RunState $RunState
    . Assert-SysmonSensorStateSchemaSection05 -RunState $RunState
    . Assert-SysmonSensorStateSchemaSection06 -RunState $RunState
    . Assert-SysmonSensorStateSchemaSection07 -RunState $RunState
}
# Returns only trusted, schema-valid state; corrupt or untrusted files are
# ignored so the sensor can rebuild a baseline without consuming forged data.
function Read-ValidatedSysmonState {
  param([Parameter(Mandatory)][string]$Path, [hashtable]$RunState)
  try { if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $null }; Assert-TrustedStateAcl -Path $Path; $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop; if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Sysmon state is not a regular file.' }; $raw = Get-BoundedUtf8FileContent -Path $item.FullName -MaximumBytes 65536; $RunState.state = $raw | ConvertFrom-Json -ErrorAction Stop; Assert-SysmonSensorStateSchema -State $RunState.state -RunState $RunState; return $RunState.state } catch { Write-Verbose "Ignoring invalid or untrusted Sysmon sensor state: $($_.Exception.Message)"; return $null }
}
function Write-SysmonStateSection01 {
  param([hashtable]$RunState)
Assert-SysmonSensorStateSchema -State $RunState.InputObject -RunState $RunState
  $directory = Split-Path -Parent $RunState.Path; Initialize-SysmonStateDirectory -directory $directory
  foreach ($protectedPath in @($RunState.Path,$RunState.Path + '.lock')) { if (Test-Path -LiteralPath $protectedPath) { $item = Get-Item -LiteralPath $protectedPath -Force -ErrorAction Stop; if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Sysmon state file or lock path is unsafe.' }; Assert-TrustedStateAcl -Path $item.FullName } }
  $RunState.lock = Open-TrustedStateFile -Path ($RunState.Path + '.lock') -Mode OpenOrCreate -Share ([IO.FileShare]::None); $RunState.stage = $null
}

function Write-SysmonStateSection02 {
  param([hashtable]$RunState)
try { Assert-TrustedStateAcl -Path ($RunState.Path + '.lock'); $RunState.stage = Join-Path $directory ('.state-' + [guid]::NewGuid().ToString('N') + '.json'); $json = $RunState.InputObject | ConvertTo-Json -Depth 10; $stageStream = Open-TrustedStateFile -Path $RunState.stage -Mode CreateNew -Share ([IO.FileShare]::None); try { $bytes = (New-Object Text.UTF8Encoding($false)).GetBytes($json); $stageStream.Write($bytes,0,$bytes.Length); $stageStream.Flush($true) } finally { $stageStream.Dispose() }; Assert-TrustedStateAcl -Path $RunState.stage; if (Test-Path -LiteralPath $RunState.Path) { [IO.File]::Replace($RunState.stage,$RunState.Path,[NullString]::Value) } else { [IO.File]::Move($RunState.stage,$RunState.Path) }; Assert-TrustedStateAcl -Path $RunState.Path } finally { $RunState.lock.Dispose(); if ($RunState.stage -and (Test-Path -LiteralPath $RunState.stage)) { Remove-Item -LiteralPath $RunState.stage -Force -ErrorAction SilentlyContinue } }
}

function Write-SysmonState {
  param([Parameter(Mandatory)]$InputObject,[Parameter(Mandatory)][string]$Path, [hashtable]$RunState)
  $RunState.InputObject = $InputObject
  $RunState.Path = $Path
    . Write-SysmonStateSection01 -RunState $RunState
    . Write-SysmonStateSection02 -RunState $RunState
}
# -----------------------------
# Catalog defaults
# -----------------------------
function Get-DefaultCatalog {
  param(
    [int]$DefaultWindowHours,
    [double]$DefaultAlpha,
    [double]$DefaultRatioFloor,
    [double]$DefaultRatioUpper,
    [int]$DefaultMinBaselineToCompare,
    [switch]$WithBuiltInRules
  )
  $rules = @()
  if ($WithBuiltInRules) {
    $rules = @(
      [pscustomobject]@{ Id = 1;  Name = 'Process Create';  Critical = $true;  MinPerWindow = 1;    MessageRegex = $null; Disabled = $false },
      [pscustomobject]@{ Id = 3;  Name = 'Network Connect'; Critical = $false; MinPerWindow = $null; MessageRegex = $null; Disabled = $false },
      [pscustomobject]@{ Id = 11; Name = 'File Create';     Critical = $false; MinPerWindow = $null; MessageRegex = $null; Disabled = $false },
      [pscustomobject]@{ Id = 16; Name = 'Config Change';   Critical = $false; MinPerWindow = $null; MessageRegex = $null; Disabled = $false },
      [pscustomobject]@{ Id = 22; Name = 'DNS Query';       Critical = $false; MinPerWindow = $null; MessageRegex = $null; Disabled = $false }
    )
  }
  [pscustomobject]@{
    WindowHours = $DefaultWindowHours
    Alpha = $DefaultAlpha
    RatioFloor = $DefaultRatioFloor
    RatioUpper = $DefaultRatioUpper
    MinBaselineToCompare = $DefaultMinBaselineToCompare
    Rules = $rules
  }
}
function Test-CatalogPropertySet {
  param(
    [Parameter(Mandatory)][pscustomobject]$Object,
    [Parameter(Mandatory)][string[]]$Allowed,
    [Parameter(Mandatory)][string]$Context
  )
  $seen = @{}
  foreach ($property in @($Object.PSObject.Properties)) {
    if (-not ($Allowed -contains $property.Name)) { throw "$Context contains unsupported property '$($property.Name)'." }
    $key = $property.Name.ToUpperInvariant()
    if ($seen.ContainsKey($key)) { throw "$Context contains duplicate property '$($property.Name)'." }
    $seen[$key] = $true
  }
}
function Test-CatalogInteger {
  param([Parameter(Mandatory)]$Value,[Parameter(Mandatory)][string]$Name,[int]$Minimum,[int]$Maximum)
  if ($Value -isnot [long] -and $Value -isnot [int]) { throw "$Name must be an integer." }
  $number = [int64]$Value
  if ($number -lt $Minimum -or $number -gt $Maximum) { throw "$Name must be between $Minimum and $Maximum." }
  return [int]$number
}
function Test-CatalogNumber {
  param([Parameter(Mandatory)]$Value,[Parameter(Mandatory)][string]$Name,[double]$Minimum,[double]$Maximum)
  if (-not (Test-SysmonNumericValue -Value $Value)) { throw "$Name must be numeric." }
  $number = [double]$Value
  if ((([double]::IsNaN($number)) -or ([double]::IsInfinity($number))) -or $number -lt $Minimum -or $number -gt $Maximum) { throw "$Name must be between $Minimum and $Maximum." }
  return $number
}
function ConvertTo-ValidatedCatalogStage01 {
  param([hashtable]$RunState)
if ($rule -isnot [pscustomobject]) { throw 'Each catalog rule must be a JSON object.' }
    Test-CatalogPropertySet -Object $rule -Allowed @('Id','Name','Critical','MinPerWindow','MessageRegex','Disabled') -Context 'Catalog rule'
    if ($null -eq $rule.PSObject.Properties['Id']) { throw 'Each catalog rule must contain Id.' }
    $ruleId = Test-CatalogInteger -Value $rule.Id -Name 'Catalog rule Id' -Minimum 1 -Maximum 65535
    if ($RunState.seenRuleIds.ContainsKey($ruleId)) { throw "Catalog contains duplicate rule Id $ruleId." }
    $RunState.seenRuleIds[$ruleId] = $true
}

function Test-CatalogRuleNameInvalid {
  param($Rule)
  return [bool]($null -ne $Rule.PSObject.Properties['Name'] -and ((($Rule.Name -isnot [string]) -or ([string]::IsNullOrWhiteSpace($Rule.Name))) -or $Rule.Name.Length -gt 128))
}

function ConvertTo-ValidatedCatalogStage02 {
if (Test-CatalogRuleNameInvalid -Rule $rule) { throw 'Catalog rule Name must be a non-empty string no longer than 128 characters.' }
    foreach ($booleanName in @('Critical','Disabled')) {
      if (($null -ne $rule.PSObject.Properties[$booleanName]) -and ($rule.$booleanName -isnot [bool])) { throw "Catalog rule $booleanName must be boolean." }
    }
}

function Test-CatalogRuleValuePresent {
  param($Rule, [string]$Name)
  return [bool](($null -ne $Rule.PSObject.Properties[$Name]) -and ($null -ne $Rule.$Name))
}

function ConvertTo-ValidatedCatalogStage03 {
if (Test-CatalogRuleValuePresent -Rule $rule -Name 'MinPerWindow') { [void](Test-CatalogInteger -Value $rule.MinPerWindow -Name 'Catalog rule MinPerWindow' -Minimum 0 -Maximum 1000000) }
    if ($null -ne $rule.PSObject.Properties['MessageRegex']) {
      if ($null -ne $rule.MessageRegex) {
        if (($rule.MessageRegex -isnot [string]) -or ($rule.MessageRegex.Length -gt 512)) { throw 'Catalog rule MessageRegex must be null or a string no longer than 512 characters.' }
        try { [void][regex]::new($rule.MessageRegex, [System.Text.RegularExpressions.RegexOptions]::CultureInvariant, [TimeSpan]::FromSeconds(1)) } catch { throw "Catalog rule MessageRegex is invalid: $($_.Exception.Message)" }
      }
    }
}

function Assert-SysmonCatalogShape {
  param($Catalog)
  if ($Catalog -isnot [pscustomobject]) { throw 'Catalog must be a JSON object.' }
  Test-CatalogPropertySet -Object $Catalog -Allowed @('WindowHours','Alpha','RatioFloor','RatioUpper','MinBaselineToCompare','Rules') -Context 'Catalog'
  if ($null -eq $Catalog.PSObject.Properties['Rules']) { throw 'Catalog must contain Rules.' }
  if ($Catalog.Rules -isnot [System.Array]) { throw 'Catalog.Rules must be an array.' }
  if (($Catalog.Rules.Count -lt 1) -or ($Catalog.Rules.Count -gt 128)) { throw 'Catalog.Rules must contain between 1 and 128 rules.' }
}
function Assert-SysmonCatalogSetting {
  param($Catalog, [string]$Property)
  switch ($Property) {
    'WindowHours' { [void](Test-CatalogInteger -Value $Catalog.$Property -Name "Catalog.$Property" -Minimum 1 -Maximum 168) }
    'MinBaselineToCompare' { [void](Test-CatalogInteger -Value $Catalog.$Property -Name "Catalog.$Property" -Minimum 0 -Maximum 1000000) }
    'Alpha' { [void](Test-CatalogNumber -Value $Catalog.$Property -Name "Catalog.$Property" -Minimum 0.01 -Maximum 1.0) }
    'RatioFloor' { [void](Test-CatalogNumber -Value $Catalog.$Property -Name "Catalog.$Property" -Minimum 0.0 -Maximum 1.0) }
    'RatioUpper' { [void](Test-CatalogNumber -Value $Catalog.$Property -Name "Catalog.$Property" -Minimum 1.0 -Maximum 1000.0) }
  }
}
function ConvertTo-ValidatedCatalog {
  param([Parameter(Mandatory)]$Catalog, [hashtable]$RunState)
  Assert-SysmonCatalogShape -Catalog $Catalog
  foreach ($property in @('WindowHours','Alpha','RatioFloor','RatioUpper','MinBaselineToCompare')) {
    if ($null -ne $Catalog.PSObject.Properties[$property]) {
      Assert-SysmonCatalogSetting -Catalog $Catalog -Property $property
    }
  }
  $RunState.seenRuleIds = @{}
  foreach ($rule in @($Catalog.Rules)) {
    . ConvertTo-ValidatedCatalogStage01 -RunState $RunState
. ConvertTo-ValidatedCatalogStage02
. ConvertTo-ValidatedCatalogStage03
  }
  return $Catalog
}
function Get-ExplicitCatalog {
  param([Parameter(Mandatory)][string]$Path, [hashtable]$RunState)
  try {
    $catalogItem = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if ($catalogItem.PSIsContainer -or $catalogItem.Length -gt 262144) { throw 'CatalogPath must be a JSON file no larger than 256 KiB.' }
  } catch {
    throw "CatalogPath could not be safely inspected: $($_.Exception.Message)"
  }
  $read = Read-JsonFileWithStatus -Path $Path
  if (-not $read.Meta.Loaded) { throw "CatalogPath $($read.Meta.Status): $($read.Meta.Error)" }
  return (ConvertTo-ValidatedCatalog -Catalog $read.Data -RunState $RunState)
}
function Write-CatalogFailureResult {
  param([Parameter(Mandatory)][string]$Message, [string]$Code = 'SYS-CatalogInvalid')
  $finding = [pscustomobject]@{ Code = $Code; Severity = 'High'; Message = $Message }
  $summary = [pscustomobject]@{ Status = 'ERROR'; CatalogPath = $CatalogPath; Error = $Message }
  $result = Get-V2ResultObject -ScriptName '17-Sysmon-Rule-Drift-Sensor.ps1' -Mode $Mode -Result 'FAIL' -Findings @($finding) -Summary $summary -Metadata @{ CatalogPathProvided = $true }
  Write-ResultObject -ResultObject $result -OutputFormat $OutputFormat -OutputPath $OutputPath
  if ($PassThru) { $result }
  exit (Get-V2ExitCode -Result 'FAIL')
}
# -----------------------------
# Event Log (audit)
# -----------------------------
function Limit-EventMessage {
  param([Parameter(Mandatory)][string]$Message)
  if ($Message.Length -le $script:MaxEventMessageLength) { return $Message }
  return ($Message.Substring(0, $script:MaxEventMessageLength) + "`r`n[TRUNCATED]")
}
function Write-AuditEvent {
  param(
    [int]$EventId,
    [string]$Message,
    [ValidateSet('Information','Warning','Error')]
    [string]$Level
  )
  $msg = Limit-EventMessage -Message $Message
  if (-not (Write-HealthEvent -LogName $script:EventLogName -Source $script:EventSourceName -Id $EventId -Level $Level -Message $msg -PassThru)) {
    # Console fallback, do not emit pipeline output.
    Write-UiLine ("[{0}][{1}] {2}" -f $Level,$EventId,$msg)
  }
}
function Resolve-SysmonSensorConfigPath {
  param([string]$Path)
  if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { Write-CatalogFailureResult -Code 'SYS-ConfigInvalid' -Message 'ConfigPath must name an existing Sysmon configuration XML file.' }
  return (Resolve-Path -LiteralPath $Path).ProviderPath
}

# -----------------------------
# Findings: every status other than OK has at least one.
# -----------------------------
function Add-SysmonStatusFinding {
  param($Findings, $Final)
  if ($Final.Status -eq 'CHANNEL_UNAVAILABLE') {
    Add-Finding -FindingList $Findings -Code 'SYS-ChannelUnavailable' -Severity 'High' -Message ("Sysmon channel unavailable (Exists={0}, Enabled={1}), so nothing was checked. {2}" -f $Final.Channel.Exists, $Final.Channel.Enabled, $Final.Channel.Error)
  }
  elseif ($Final.Status -eq 'NO_RULES') {
    Add-Finding -FindingList $Findings -Code 'SYS-NoRules' -Severity 'Medium' -Message 'No rules configured, so nothing was checked. Use -CatalogPath or -UseBuiltInDefaultRules.'
  }
  elseif ($Final.Status -eq 'ERROR') {
    $reason = if ($Final.PSObject.Properties['Error']) { $Final.Error } elseif ($Final.Evidence) { $Final.Evidence.Error }
    Add-Finding -FindingList $Findings -Code 'SYS-Error' -Severity 'High' -Message ("The Sysmon events could not be fully evaluated. {0}" -f $reason)
  }
}
function Add-SysmonRuleFinding {
  param($Findings, $Final)
  foreach ($rule in @($Final.Rules | Where-Object { $_.Status -ne 'OK' })) {
    $severity = if ($rule.Status -eq 'HARDZERO') { 'High' } else { 'Medium' }
    Add-Finding -FindingList $Findings -Code 'SYS-RuleAnomaly' -Severity $severity -Message ("Event {0} ({1}): {2}, count {3}." -f $rule.Id, $rule.Name, $rule.Status, $rule.Count)
  }
  if ($Final.Evidence -and $Final.Evidence.Complete -and -not $Final.StateWriteOk) {
    Add-Finding -FindingList $Findings -Code 'SYS-StateWriteFailed' -Severity 'Medium' -Message 'The baseline state could not be written.'
  }
}
function Add-SysmonActionFinding {
  param($Findings, $Final)
  if ($Final.Remediation -and $Final.Remediation.Error) {
    Add-Finding -FindingList $Findings -Code 'SYS-RemediationFailed' -Severity 'High' -Message ("The configuration was not applied again: {0}" -f $Final.Remediation.Error)
  }
  $action = $Final.Channel.EnableAction
  if ($action -eq 'Enabled') { Add-Finding -FindingList $Findings -Code 'SYS-ChannelEnabled' -Severity 'Info' -Message 'The Sysmon channel was enabled.' }
  elseif ($action) { Add-Finding -FindingList $Findings -Code 'SYS-ChannelNotEnabled' -Severity 'Medium' -Message ("The Sysmon channel was not enabled ({0}); enabling needs -Mode Remediate, elevation and confirmation." -f $action) }
}
function Get-SysmonSensorFindings {
  param([Parameter(Mandatory)]$Final)
  $findings = Get-FindingsList
  Add-SysmonStatusFinding -Findings $findings -Final $Final
  Add-SysmonRuleFinding -Findings $findings -Final $Final
  Add-SysmonActionFinding -Findings $findings -Final $Final
  return , $findings.ToArray()
}
# -----------------------------
# Counting
# -----------------------------
# Runs Get-WinEvent in a disposable pipeline with count and time limits because
# a busy or damaged event channel must not block the monitoring run indefinitely.
# -----------------------------
# Remediation
# -----------------------------
# HARDZERO remediation launches another PowerShell script, so normalize the path
# to a real file inside this repo's scripts directory before any signature check
# or process launch. This prevents catalog/profile input from selecting an
# arbitrary local script through traversal or reparse points.
# Enumerates the fixed code closure required by remediation; explicit membership
# prevents arbitrary files added to lib/ or scripts/ from becoming executable.
# Verifies every closure member is a trusted regular file before the caller
# acquires handles that keep those exact files immutable during launch.
# Launches only the trusted updater closure in Windows PowerShell and reports a
# structured outcome; the sensor never remediates inline in its own process.

. (Join-Path $PSScriptRoot '17-Sysmon-Rule-Drift-Sensor.runtime.ps1')
