<#
.SYNOPSIS
Internal catalog, collection, and evidence helpers for the Defender IOC sweep.

.DESCRIPTION
Shared run state, rule matching, process checks and the order of the sweep.
The entry script imports shared modules first, making this dot-sourced file's
state dependencies explicit and keeping source failures visible in the result.
#>
# Proof, evidence and registry backups stay in a folder that only administrators can change.
$script:IocDataBase = [Environment]::GetFolderPath('CommonApplicationData')
$script:DefaultEvidenceDir = Join-Path (Join-Path (Join-Path $script:IocDataBase 'BaselineOpsForWindows') 'Evidence') 'IOC-Sweep'
$script:DefaultProofOutFile = Join-Path $script:DefaultEvidenceDir 'IOC-Sweep-Defender-proof.json'
. (Join-Path $PSScriptRoot '11-IOC-Sweep-Defender.catalog.ps1')
. (Join-Path $PSScriptRoot '11-IOC-Sweep-Defender.observations.ps1')
. (Join-Path $PSScriptRoot '11-IOC-Sweep-Defender.defender.ps1')
. (Join-Path $PSScriptRoot '11-IOC-Sweep-Defender.report.ps1')
function Initialize-IocRuntimeContext { $script:IocRemediate = [bool]$script:__V2Context.Remediate }
function Get-ObjPropValue {
  param([Parameter(Mandatory=$true)] $Obj, [Parameter(Mandatory=$true)] [string] $Name)
  try { if ($null -eq $Obj) { return $null }; $p = $Obj.PSObject.Properties[$Name]; if ($p) { return $p.Value } }
  catch { Write-Verbose ("IOC object property access failed for '{0}': {1}" -f $Name,$_.Exception.Message) }
  return $null
}
function Get-OrDefault([object]$Value, [object]$Default) { if ($null -ne $Value -and "$Value" -ne '') { return $Value }; return $Default }
function Get-ProcessImageSha256([int]$ProcessId) { try { $p = Get-Process -Id $ProcessId -ErrorAction Stop; if ($p.Path) { return Get-FileSha256 -Path $p.Path } } catch { Write-Verbose ("Process image hash lookup failed for PID {0}: {1}" -f $ProcessId,$_.Exception.Message) }; return $null }
# The second value is $null when the signature could not be read, which is not the same as unsigned.
function Get-FilePublisher([string]$File) {
  if (-not $File -or -not (Test-Path -LiteralPath $File)) { return $null, $null }
  try {
    $sig = Get-AuthenticodeSignature -LiteralPath $File -ErrorAction Stop
    # Assigned first: an if without output would vanish from the returned pair.
    $subject = $null
    if ($sig.SignerCertificate) { $subject = $sig.SignerCertificate.Subject }
    return $subject, ($sig.Status -eq 'Valid')
  } catch { return $null, $null }
}
function Convert-RegProviderToRegExePath([string]$KeyPath) { if (-not $KeyPath) { return $null }; $p = $KeyPath; if ($p -like 'Registry::*') { $p = $p -replace '^Registry::','' }; $p = $p.Replace('HKLM:\','HKEY_LOCAL_MACHINE\').Replace('HKCU:\','HKEY_CURRENT_USER\').Replace('HKCR:\','HKEY_CLASSES_ROOT\').Replace('HKU:\','HKEY_USERS\').Replace('HKCC:\','HKEY_CURRENT_CONFIG\'); return $p }
# Exports registry evidence through the shared native wrapper so command
# resolution and argument handling use the repository's hardened boundary.
function Export-Reg([string]$RegPath,[string]$OutFile) { try { $res = Invoke-RegExe -Arguments @('export', $RegPath, $OutFile, '/y'); if ($res -eq $true) { return $true, $OutFile }; return $false, 'reg-export-failed' } catch { return $false, $_.Exception.Message } }
function Add-IocSourceStatus {
  [CmdletBinding()] param([Parameter(Mandatory)][string]$Name,[Parameter(Mandatory)][bool]$Attempted,[Parameter(Mandatory)][bool]$Succeeded,[string]$ErrorMessage)
  $script:IocRun.Proof.SourceStatus[$Name] = [ordered]@{ Attempted = $Attempted; Succeeded = $Succeeded; Error = $ErrorMessage }
  if ($Attempted -and -not $Succeeded -and -not [string]::IsNullOrWhiteSpace($ErrorMessage)) { $msg = "{0} source failed: {1}" -f $Name, $ErrorMessage; $script:IocRun.Proof.Errors.Add($msg); [void](Add-Finding -FindingList $script:IocRun.Findings -Code 'IOC-SourceFailed' -Severity 'High' -Message $msg -Extra @{ Source = $Name }) }
}

function New-IocMembershipSet {
  [CmdletBinding()]
  param([object[]]$Values)
  $set = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
  foreach ($value in $Values) { if ($null -ne $value) { [void]$set.Add([string]$value) } }
  return ,$set
}

function Get-IocDnsEntryName {
  [CmdletBinding()]
  param([Parameter(Mandatory)]$DnsEntry)
  foreach ($name in @('Entry','Name','RecordName')) {
    $value = Get-ObjPropValue $DnsEntry $name
    if ($value) { return [string]$value }
  }
  return $null
}

function New-IocDnsEntryIndex {
  [CmdletBinding()]
  param([object[]]$DnsEntries)
  $index = [System.Collections.Generic.Dictionary[string, System.Collections.Generic.List[object]]]::new([System.StringComparer]::OrdinalIgnoreCase)
  foreach ($entry in $DnsEntries) {
    $name = Get-IocDnsEntryName -DnsEntry $entry
    if (-not $name) { continue }
    $entryList = $null
    if (-not $index.TryGetValue($name, [ref]$entryList)) { $entryList = [System.Collections.Generic.List[object]]::new(); $index[$name] = $entryList }
    $entryList.Add($entry)
  }
  return ,$index
}

function Get-IocIndexedDomainMatches {
  [CmdletBinding()]
  param([object[]]$Domains, [Parameter(Mandatory)][AllowEmptyCollection()]$DnsEntryIndex)
  $domainMatches = [System.Collections.Generic.List[object]]::new()
  foreach ($domain in $Domains) {
    $entries = $null
    if ($null -ne $domain -and $DnsEntryIndex.TryGetValue([string]$domain, [ref]$entries)) { $domainMatches.AddRange($entries) }
  }
  return $domainMatches.ToArray()
}

function New-IocRunState {
  [CmdletBinding()] param([Parameter(Mandatory)]$PublicCmdlet)
  $proof = [ordered]@{
    Time = (Get-Date).ToString('s'); Hostname = $env:COMPUTERNAME; User = $env:USERNAME; IsAdmin = (Test-IsAdmin)
    Params = @{ CatalogPath = (Get-OrDefault $CatalogPath ''); ConfigPath = (Get-OrDefault $ConfigPath ''); Remediate = [bool]$script:IocRemediate; CollectEvidence = [bool]$CollectEvidence; ScanType = $ScanType; CustomScanPaths = @($CustomScanPaths); Strict = [bool]$Strict; PassThru = [bool]$PassThru }
    Catalog = @{ Source = ''; Errors = @() }; Scan = @{ Requested = $ScanType; Result = 'not-run'; MpCmdRun = $null }
    Findings = @{ Files = [Collections.Generic.List[object]]::new(); Registry = [Collections.Generic.List[object]]::new(); Services = [Collections.Generic.List[object]]::new(); Tasks = [Collections.Generic.List[object]]::new(); Processes = [Collections.Generic.List[object]]::new(); Network = [Collections.Generic.List[object]]::new() }
    Actions = [Collections.Generic.List[string]]::new(); Errors = [Collections.Generic.List[string]]::new(); SourceStatus = @{}; Summary = @{}
  }
  return [ordered]@{ Proof = $proof; Findings = (Get-FindingsList); Ok = $true; FoundAny = $false; OutFile = $script:DefaultProofOutFile; EvidenceDir = $script:DefaultEvidenceDir; EvidenceReady = $null; Token = 'FAIL'; Catalog = $null; PublicCmdlet = $PublicCmdlet }
}

function Initialize-IocRunCatalog {
  $loaded = Import-IocCatalog -CatalogPath $CatalogPath -ConfigPath $ConfigPath
  $script:IocRun.Catalog = $loaded.Catalog; Initialize-IocRegexRules -Catalog $script:IocRun.Catalog
  $script:IocRun.Proof.Catalog.Source = $loaded.Source
  $proofObject = $script:IocRun.Catalog.Proof
  $configuredProofPath = if ($proofObject) { Get-ObjPropValue $proofObject 'OutFile' } else { $null }
  $script:IocRun.OutFile = Resolve-OperatorControlledOutputPath -DefaultPath $script:DefaultProofOutFile `
    -ConfiguredPath $configuredProofPath -SettingName 'Proof.OutFile' -InputKind catalog
  $script:IocRun.EvidenceDir = Resolve-OperatorControlledOutputPath -DefaultPath $script:DefaultEvidenceDir `
    -ConfiguredPath $script:IocRun.Catalog.EvidenceDir -SettingName 'EvidenceDir' -InputKind catalog
  if ((Get-IocIndicatorCount -Catalog $script:IocRun.Catalog) -eq 0) {
    [void](Add-Finding -FindingList $script:IocRun.Findings -Code 'IOC-NoIndicators' -Severity 'Medium' -Message 'No indicators are configured, so none were checked. Give a catalog with -CatalogPath.')
  }
}

function Test-IocEvidenceFolder {
  if ($null -eq $script:IocRun.EvidenceReady) {
    try { $null = Initialize-ProtectedDirectory -Path $script:IocRun.EvidenceDir -Base $script:IocDataBase; $script:IocRun.EvidenceReady = $true }
    catch {
      $script:IocRun.EvidenceReady = $false
      $message = "The evidence folder could not be prepared: $($_.Exception.Message)"
      [void](Add-Finding -FindingList $script:IocRun.Findings -Code 'IOC-EvidenceFolder' -Severity 'Medium' -Message $message)
      if ($CollectEvidence) { $script:IocRun.Proof.Errors.Add($message) }
    }
  }
  return $script:IocRun.EvidenceReady
}

# One rule for files, file globs and processes: a given hash decides, otherwise the signer.
function Test-IocRuleMatch {
  param($Rule,[string]$Sha,[string]$Publisher)
  $expectedSha = [string](Get-ObjPropValue $Rule 'Sha256'); $expectedSigner = [string](Get-ObjPropValue $Rule 'Signer')
  $shaMatches = [bool]($expectedSha -and $Sha -and ($Sha -ieq $expectedSha)); $signerMatches = [bool]($expectedSigner -and $Publisher -and ($Publisher -like ("*{0}*" -f $expectedSigner)))
  $matched = if ($expectedSha) { $shaMatches } else { $signerMatches }
  return [pscustomobject]@{ Matched = $matched; Sha256 = $shaMatches; Signer = $signerMatches }
}

function Get-IocProcesses {
  if (@($script:IocRun.Catalog.Processes).Count -eq 0) { return @() }
  try { $processes = @(Get-Process -ErrorAction Stop); Add-IocSourceStatus -Name 'Processes' -Attempted $true -Succeeded $true; return $processes }
  catch { Add-IocSourceStatus -Name 'Processes' -Attempted $true -Succeeded $false -ErrorMessage $_.Exception.Message; Write-Warning "IOC process sweep error: $($_.Exception.Message)"; return @() }
}

function Invoke-IocProcesses {
  $processes = @(Get-IocProcesses)
  if (@($script:IocRun.Catalog.Processes).Count -gt 0 -and -not $script:IocRun.Proof.IsAdmin) {
    [void](Add-Finding -FindingList $script:IocRun.Findings -Code 'IOC-ProcessesPartial' -Severity 'Medium' -Message 'Not elevated: the image path of other accounts'' processes cannot be read, so process rules were checked only in part.')
  }
  foreach ($rule in @($script:IocRun.Catalog.Processes)) {
    foreach ($process in $processes) {
      Invoke-IocProcessRule -Rule $rule -Process $process
    }
  }
}

function Invoke-IocProcessRule {
  param($Rule,$Process)
  try { $image = $Process.Path } catch { $image = $null }; if (-not $image -or -not $Rule.__IocImageRegex.IsMatch([string]$image)) { return }
  $sha = Get-ProcessImageSha256 -ProcessId $Process.Id; $publisher,$valid = Get-FilePublisher $image
  if (((Get-ObjPropValue $Rule 'Sha256') -or (Get-ObjPropValue $Rule 'Signer')) -and -not (Test-IocRuleMatch -Rule $Rule -Sha $sha -Publisher $publisher).Matched) { return }
  $script:IocRun.FoundAny = $true; $finding = [ordered]@{ Name = $Process.Name; Id = $Process.Id; Path = $image; Sha256 = $sha; Publisher = $publisher; Signed = $valid; Action = (Get-ObjPropValue $Rule 'Action') }
  $script:IocRun.Proof.Findings.Processes.Add($finding); [void](Add-Finding -FindingList $script:IocRun.Findings -Code 'IOC-ProcessMatch' -Severity 'High' -Message "IOC process match: $($Process.Name) ($($Process.Id))" -Extra $finding)
}

function Invoke-IocSweepWork {
  try {
    Initialize-IocRunCatalog
  } catch {
    $script:IocRun.Ok = $false; $script:IocRun.Proof.Catalog.Errors = @($_.Exception.Message); $script:IocRun.Proof.Errors.Add($_.Exception.Message)
    [void](Add-Finding -FindingList $script:IocRun.Findings -Code 'IOC-CatalogUnusable' -Severity 'High' -Message $_.Exception.Message)
    return
  }
  try {
    # The scan comes last: it can remove the files that the rules above hash and copy.
    Invoke-IocFileRules; Invoke-IocGlobRules; Invoke-IocRegistryRules; Invoke-IocServices; Invoke-IocTasks; Invoke-IocProcesses; Invoke-IocNetwork; Invoke-IocDefenderScan
  } catch {
    $script:IocRun.Ok = $false; $script:IocRun.Proof.Errors.Add("IOC sweep failed: $($_.Exception.Message)")
  }
}
