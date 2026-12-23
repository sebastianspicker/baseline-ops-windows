<#
.SYNOPSIS
File, registry, service, task and network indicator checks.

.DESCRIPTION
"Not found" and "could not be read" are kept apart: every source that could not be read is recorded.
#>
function Add-IocReadFailure {
  param([string]$Name, [string]$Message)
  Add-IocSourceStatus -Name $Name -Attempted $true -Succeeded $false -ErrorMessage $Message
}

function Add-IocFileEvidence {
  param([string]$Path)
  if (-not $CollectEvidence) { return $null }
  if (-not (Test-IocEvidenceFolder)) { return $null }
  $copied,$output = Copy-ToEvidence -SourcePath $Path -EvidenceBaseDir $script:IocRun.EvidenceDir
  if ($copied) { return $output }
  $script:IocRun.Proof.Errors.Add("Evidence copy failed ($Path): $output"); $script:IocRun.Ok = $false; return $null
}

function Test-IocIdentityUnread {
  param($Rule, [string]$Sha, $Valid)
  if (Get-ObjPropValue $Rule 'Sha256') { return (-not $Sha) }
  return ($null -eq $Valid)
}

function Invoke-IocFileCandidate {
  param($Rule, [string]$Path, [string]$Kind)
  $sha = Get-FileSha256 -Path $Path; $publisher,$valid = Get-FilePublisher $Path
  if (Test-IocIdentityUnread -Rule $Rule -Sha $sha -Valid $valid) { Add-IocReadFailure -Name "File $Path" -Message 'The hash or signature could not be read.'; return }
  $match = Test-IocRuleMatch -Rule $Rule -Sha $sha -Publisher $publisher
  if (-not $match.Matched) { return }
  $script:IocRun.FoundAny = $true
  $finding = [ordered]@{ Kind = $Kind; Path = $Path; Sha256 = $sha; Publisher = $publisher; Signed = $valid; Evidence = (Add-IocFileEvidence -Path $Path); Action = (Get-ObjPropValue $Rule 'Action'); Match = [ordered]@{ Sha256 = $match.Sha256; Signer = $match.Signer } }
  $script:IocRun.Proof.Findings.Files.Add($finding)
  [void](Add-Finding -FindingList $script:IocRun.Findings -Code 'IOC-FileMatch' -Severity 'High' -Message "IOC file match: $Path" -Extra $finding)
}

function Invoke-IocFileRule {
  param($Rule)
  $path = Expand-Env ([string](Get-ObjPropValue $Rule 'Path'))
  try { $item = Get-Item -LiteralPath $path -Force -ErrorAction Stop }
  catch {
    if ($_.CategoryInfo.Category -ne 'ObjectNotFound') { Add-IocReadFailure -Name "File $path" -Message $_.Exception.Message }
    return
  }
  if (-not $item.PSIsContainer) { Invoke-IocFileCandidate -Rule $Rule -Path $path -Kind 'File' }
}

function Invoke-IocGlobRule {
  param($Rule)
  $glob = Expand-Env ([string](Get-ObjPropValue $Rule 'Glob'))
  try { $hits = @(Get-ChildItem -LiteralPath (Split-Path $glob -Parent) -Filter (Split-Path $glob -Leaf) -File -Force -ErrorAction Stop) }
  catch {
    if ($_.CategoryInfo.Category -ne 'ObjectNotFound') { Add-IocReadFailure -Name "File $glob" -Message $_.Exception.Message }
    return
  }
  foreach ($hit in $hits) { Invoke-IocFileCandidate -Rule $Rule -Path $hit.FullName -Kind 'Glob' }
}

function Invoke-IocFileRules { foreach ($rule in @($script:IocRun.Catalog.Files)) { Invoke-IocFileRule -Rule $rule } }
function Invoke-IocGlobRules { foreach ($rule in @($script:IocRun.Catalog.FileGlobs)) { Invoke-IocGlobRule -Rule $rule } }

# HKU, HKCR and HKCC have no drive by default, so they are read through the registry provider.
function ConvertTo-IocRegistryPath {
  param([string]$Path)
  return ($Path -replace '^HKU:\\', 'Registry::HKEY_USERS\' -replace '^HKCR:\\', 'Registry::HKEY_CLASSES_ROOT\' -replace '^HKCC:\\', 'Registry::HKEY_CURRENT_CONFIG\' -replace '^HKEY_', 'Registry::HKEY_')
}

function Export-IocRegistryKey {
  param([string]$Key)
  if (-not (Test-IocEvidenceFolder)) { return $null }
  $safeKey = $Key -replace '[\\/:*?"<>|]', '_'
  if ($safeKey.Length -gt 100) { $safeKey = $safeKey.Substring($safeKey.Length - 100) }
  # A new name each time: an earlier backup must keep the values it saved.
  $outputPath = Join-Path $script:IocRun.EvidenceDir ('reg-{0}-{1}.reg' -f $safeKey, (Get-Date).ToString('yyyyMMdd-HHmmss-fffffff'))
  $exported,$output = Export-Reg -RegPath (Convert-RegProviderToRegExePath $Key) -OutFile $outputPath
  if ($exported) { return $output }
  $script:IocRun.Proof.Errors.Add("Reg export failed ($Key): $output"); $script:IocRun.Ok = $false; return $null
}

function Remove-IocRegistryValue {
  param([string]$Path, [string]$Key, [string]$Value, [string]$Backup)
  try {
    Remove-ItemProperty -LiteralPath $Key -Name $Value -Force -ErrorAction Stop
    $left = Get-ItemProperty -LiteralPath $Key -ErrorAction Stop
    if ($left -and $left.PSObject.Properties[$Value]) { throw 'the value is still there.' }
    $script:IocRun.Proof.Actions.Add("Registry neutralized: $Path (previous value saved to $Backup)")
  } catch { $script:IocRun.Proof.Errors.Add("Registry neutralize failed ($Path): $($_.Exception.Message)"); $script:IocRun.Ok = $false }
}

function Invoke-IocRegistryRemediation {
  param($Rule, [string]$Path, [string]$Key, [string]$Value, [string]$Backup)
  if (-not $script:IocRemediate -or (Get-ObjPropValue $Rule 'Action') -ne 'neutralize') { return }
  if (-not $script:IocRun.PublicCmdlet.ShouldProcess($Path, 'Neutralize registry value')) { $script:IocRun.Proof.Actions.Add("Registry neutralize skipped by ShouldProcess: $Path"); return }
  if (-not $Backup) { $Backup = Export-IocRegistryKey -Key $Key }
  if (-not $Backup) { $script:IocRun.Proof.Errors.Add("Registry value was not removed, because it could not be saved first: $Path"); $script:IocRun.Ok = $false; return }
  Remove-IocRegistryValue -Path $Path -Key $Key -Value $Value -Backup $Backup
}

function Read-IocRegistryKey {
  param([string]$Key, [string]$Path)
  try { $property = Get-ItemProperty -LiteralPath $Key -ErrorAction Stop }
  catch {
    if ($_.CategoryInfo.Category -ne 'ObjectNotFound') { Add-IocReadFailure -Name "Registry $Path" -Message $_.Exception.Message; return $null }
    $property = $null
  }
  Add-IocSourceStatus -Name "Registry $Path" -Attempted $true -Succeeded $true
  return $property
}

function Invoke-IocRegistryRule {
  param($Rule)
  $path = [string](Get-ObjPropValue $Rule 'Path'); $full = ConvertTo-IocRegistryPath $path
  $split = $full.LastIndexOf('\'); $key = $full.Substring(0, $split); $value = $full.Substring($split + 1)
  $property = Read-IocRegistryKey -Key $key -Path $path
  if (-not $property -or -not $property.PSObject.Properties[$value]) { return }
  $data = $property.$value
  if ((Get-ObjPropValue $Rule 'DataRegex') -and -not $Rule.__IocDataRegex.IsMatch([string]$data)) { return }
  $script:IocRun.FoundAny = $true
  $evidence = if ($CollectEvidence) { Export-IocRegistryKey -Key $key }
  $finding = [ordered]@{ Path = $path; Data = $data; Evidence = $evidence; Action = (Get-ObjPropValue $Rule 'Action') }
  $script:IocRun.Proof.Findings.Registry.Add($finding)
  [void](Add-Finding -FindingList $script:IocRun.Findings -Code 'IOC-RegistryMatch' -Severity 'High' -Message "IOC registry match: $path" -Extra $finding)
  Invoke-IocRegistryRemediation -Rule $Rule -Path $path -Key $key -Value $value -Backup $evidence
}

function Invoke-IocRegistryRules { foreach ($rule in @($script:IocRun.Catalog.Registry)) { Invoke-IocRegistryRule -Rule $rule } }

function Get-IocServiceByName {
  param([string]$Name)
  return Get-CimInstance -ClassName Win32_Service -Filter ("Name='{0}'" -f ($Name -replace "'", "''")) -ErrorAction Stop
}

# A failed stop must not prevent the disable; the readback decides what is reported as done.
function Set-IocServiceContained {
  param($Service, [string]$Action)
  if ($Service.State -ne 'Stopped') {
    try { Stop-Service -Name $Service.Name -Force -ErrorAction Stop } catch { $script:IocRun.Proof.Errors.Add("Service stop failed ($($Service.Name)): $($_.Exception.Message)") }
  }
  if ($Action -eq 'disable') { Set-Service -Name $Service.Name -StartupType Disabled -ErrorAction Stop }
}

function Test-IocServiceContained {
  param($Service, [string]$Action)
  if (-not $Service -or $Service.State -ne 'Stopped') { return $false }
  return ($Action -ne 'disable' -or $Service.StartMode -eq 'Disabled')
}

function Invoke-IocServiceRemediation {
  param($Service, [string]$Action)
  if (-not $script:IocRemediate -or $Action -notin @('disable', 'stop')) { return }
  if (-not $script:IocRun.PublicCmdlet.ShouldProcess($Service.Name, "Contain service ($Action)")) { $script:IocRun.Proof.Actions.Add("Service remediation skipped by ShouldProcess: $($Service.Name) ($Action)"); return }
  try {
    Set-IocServiceContained -Service $Service -Action $Action
    if (-not (Test-IocServiceContained -Service (Get-IocServiceByName -Name $Service.Name) -Action $Action)) { throw 'the service does not show the requested state.' }
    $script:IocRun.Proof.Actions.Add("Service remediated: $($Service.Name) ($Action; before: $($Service.State), $($Service.StartMode))")
  } catch { $script:IocRun.Proof.Errors.Add("Service remediation failed ($($Service.Name)): $($_.Exception.Message)"); $script:IocRun.Ok = $false }
}

function Invoke-IocServiceRule {
  param($Rule, $Service)
  $image = $Service.PathName
  if ((Get-ObjPropValue $Rule 'ImagePathRegex') -and -not $Rule.__IocImagePathRegex.IsMatch([string]$image)) { return }
  $script:IocRun.FoundAny = $true; $action = [string](Get-ObjPropValue $Rule 'Action')
  $finding = [ordered]@{ Name = $Service.Name; DisplayName = $Service.DisplayName; State = $Service.State; StartMode = $Service.StartMode; ImagePath = $image; Action = $action }
  $script:IocRun.Proof.Findings.Services.Add($finding)
  [void](Add-Finding -FindingList $script:IocRun.Findings -Code 'IOC-ServiceMatch' -Severity 'High' -Message "IOC service match: $($Service.Name)" -Extra $finding)
  Invoke-IocServiceRemediation -Service $Service -Action $action
}

function Invoke-IocServices {
  $rules = @($script:IocRun.Catalog.Services); $failed = $false
  foreach ($rule in $rules) {
    try {
      $service = Get-IocServiceByName -Name ([string](Get-ObjPropValue $rule 'Name'))
      if ($service) { Invoke-IocServiceRule -Rule $rule -Service $service }
    } catch { $failed = $true; Add-IocReadFailure -Name 'Services' -Message $_.Exception.Message }
  }
  if ($rules.Count -gt 0 -and -not $failed) { Add-IocSourceStatus -Name 'Services' -Attempted $true -Succeeded $true }
}

function Get-IocScheduledTasks {
  if (@($script:IocRun.Catalog.ScheduledTasks).Count -eq 0) { return @() }
  try { $tasks = @(Get-ScheduledTask -ErrorAction Stop); Add-IocSourceStatus -Name 'ScheduledTasks' -Attempted $true -Succeeded $true; return $tasks }
  catch { Add-IocReadFailure -Name 'ScheduledTasks' -Message $_.Exception.Message; return @() }
}

function Invoke-IocTaskRemediation {
  param($Task, [string]$FullPath, [string]$Action)
  if (-not $script:IocRemediate -or $Action -ne 'disable') { return }
  if (-not $script:IocRun.PublicCmdlet.ShouldProcess($FullPath, 'Disable scheduled task')) { $script:IocRun.Proof.Actions.Add("Task disable skipped by ShouldProcess: $FullPath"); return }
  try {
    $previous = [string]$Task.State
    Disable-ScheduledTask -TaskName $Task.TaskName -TaskPath $Task.TaskPath -ErrorAction Stop | Out-Null
    $after = Get-ScheduledTask -TaskName $Task.TaskName -TaskPath $Task.TaskPath -ErrorAction Stop
    if ([string]$after.State -ne 'Disabled') { throw 'the task is still enabled.' }
    $script:IocRun.Proof.Actions.Add("Task disabled: $FullPath (before: $previous)")
  } catch { $script:IocRun.Proof.Errors.Add("Task disable failed ($FullPath): $($_.Exception.Message)"); $script:IocRun.Ok = $false }
}

# Task objects have no Enabled property; State says whether a task is disabled.
function Invoke-IocTaskRule {
  param($Rule, $Task)
  $full = $Task.TaskPath + $Task.TaskName
  if (-not $Rule.__IocTaskRegex.IsMatch([string]$full)) { return }
  $script:IocRun.FoundAny = $true; $state = [string]$Task.State; $action = [string](Get-ObjPropValue $Rule 'Action')
  $finding = [ordered]@{ Path = $full; Enabled = ($state -ne 'Disabled'); State = $state; Action = $action }
  $script:IocRun.Proof.Findings.Tasks.Add($finding)
  [void](Add-Finding -FindingList $script:IocRun.Findings -Code 'IOC-TaskMatch' -Severity 'High' -Message "IOC task match: $full" -Extra $finding)
  Invoke-IocTaskRemediation -Task $Task -FullPath $full -Action $action
}

function Invoke-IocTasks {
  $allTasks = @(Get-IocScheduledTasks)
  foreach ($rule in @($script:IocRun.Catalog.ScheduledTasks)) {
    foreach ($task in $allTasks) { Invoke-IocTaskRule -Rule $rule -Task $task }
  }
}

function Add-IocIpFindings {
  param([Parameter(Mandatory)]$NetworkFindings)
  $ipSet = New-IocMembershipSet -Values @($script:IocRun.Catalog.IPs); if ($ipSet.Count -eq 0) { return }
  try { $connections = @(Get-NetTCPConnection -State Established,SynSent,SynReceived -ErrorAction Stop); Add-IocSourceStatus -Name 'NetworkConnections' -Attempted $true -Succeeded $true }
  catch { Add-IocReadFailure -Name 'NetworkConnections' -Message $_.Exception.Message; $connections = @() }
  foreach ($connection in $connections) {
    if (-not $ipSet.Contains([string]$connection.RemoteAddress)) { continue }; $script:IocRun.FoundAny = $true; $processName = $null
    try { $processName = (Get-Process -Id $connection.OwningProcess -ErrorAction Stop).Name } catch { $processName = $null }
    $finding = [ordered]@{ Kind = 'IP'; Remote = $connection.RemoteAddress; Local = $connection.LocalAddress; LPort = $connection.LocalPort; RPort = $connection.RemotePort; State = $connection.State; OwningProcess = $connection.OwningProcess; ProcessName = $processName }
    $NetworkFindings.Add($finding); [void](Add-Finding -FindingList $script:IocRun.Findings -Code 'IOC-NetworkIPMatch' -Severity 'High' -Message "IOC network match: IP $($connection.RemoteAddress)" -Extra $finding)
  }
}

function Add-IocDomainFindings {
  param([Parameter(Mandatory)]$NetworkFindings)
  $domains = @($script:IocRun.Catalog.Domains); if ($domains.Count -eq 0) { return }
  try {
    $dns = @(Get-DnsClientCache -ErrorAction Stop); Add-IocSourceStatus -Name 'DnsCache' -Attempted $true -Succeeded $true; $index = New-IocDnsEntryIndex -DnsEntries $dns
    foreach ($hit in Get-IocIndexedDomainMatches -Domains $domains -DnsEntryIndex $index) {
      $entry = Get-IocDnsEntryName -DnsEntry $hit; if (-not $entry) { continue }; $script:IocRun.FoundAny = $true; $type = Get-ObjPropValue $hit 'Type'; if (-not $type) { $type = Get-ObjPropValue $hit 'RecordType' }
      $finding = [ordered]@{ Kind = 'Domain'; Entry = $entry; Type = $type; Data = (Get-ObjPropValue $hit 'Data') }
      $NetworkFindings.Add($finding); [void](Add-Finding -FindingList $script:IocRun.Findings -Code 'IOC-NetworkDomainMatch' -Severity 'High' -Message "IOC network match: Domain $entry" -Extra $finding)
    }
  } catch { Add-IocReadFailure -Name 'DnsCache' -Message $_.Exception.Message }
}

function Invoke-IocNetwork {
  $findings = [Collections.Generic.List[object]]::new(); Add-IocIpFindings -NetworkFindings $findings; Add-IocDomainFindings -NetworkFindings $findings
  if ($findings.Count -gt 0) { $script:IocRun.Proof.Findings.Network = $findings }
}
