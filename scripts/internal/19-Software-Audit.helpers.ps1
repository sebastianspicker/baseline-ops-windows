#requires -version 5.1
<#
.SYNOPSIS
Private inventory, catalog, classification, and reporting helpers for software audit.
.DESCRIPTION
Keeps the public endpoint thin while preserving registry ordering, filtering,
deduplication, classification, event, proof, console, and v2 result contracts.
#>

function Get-SoftwareCatalogRuleArray {
  [CmdletBinding()]
  [OutputType([object[]])]
  param($CatalogObject, [Parameter(Mandatory)][string]$Name)
  if (-not $CatalogObject -or -not $CatalogObject.PSObject) {
    return @()
  }
  $property = $CatalogObject.PSObject.Properties[$Name]
  if (-not $property -or -not $property.Value) {
    return @()
  }
  return @($property.Value)
}

function Get-CatalogWrapper {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)][string]$Source,
    [Parameter(Mandatory)][bool]$Loaded,
    $CatalogObject,
    [object[]]$Issues = @(),
    [object[]]$Attempts = @()
  )
  [pscustomobject]@{
    Meta = [pscustomobject]@{ Source = $Source
      Loaded = $Loaded
      Issues = @($Issues)
      Attempts = @($Attempts)
    }
    Whitelist = @(Get-SoftwareCatalogRuleArray -CatalogObject $CatalogObject -Name 'Whitelist')
    Blacklist = @(Get-SoftwareCatalogRuleArray -CatalogObject $CatalogObject -Name 'Blacklist')
  }
}

# A catalog that was asked for is never replaced by the built-in one: the audit stops instead.
function Assert-SoftwareRule {
  param($Rule, [string]$List)
  if ($Rule -isnot [System.Management.Automation.PSCustomObject]) { throw "Software catalog cannot be used: every $List entry must be an object." }
  $patterns = @('NameRegex', 'VendorRegex' | ForEach-Object { Get-OptionalProperty -Object $Rule -Name $_ } | Where-Object { $null -ne $_ -and '' -ne $_ })
  # A rule without any pattern would match every program.
  if ($patterns.Count -eq 0) { throw "Software catalog cannot be used: a $List entry has neither NameRegex nor VendorRegex." }
  foreach ($pattern in $patterns) { Assert-SoftwarePattern -Pattern $pattern -List $List }
}

function Assert-SoftwarePattern {
  param($Pattern, [string]$List)
  if ($Pattern -isnot [string]) { throw "Software catalog cannot be used: a $List pattern is not a string." }
  try { $null = [regex]::new($Pattern) }
  catch { throw "Software catalog cannot be used: invalid $List pattern '$Pattern'." }
}

function Assert-SoftwareCatalog {
  param([Parameter(Mandatory)]$Catalog)
  $count = 0
  foreach ($list in 'Whitelist', 'Blacklist') {
    $property = $Catalog.PSObject.Properties[$list]
    if (-not $property -or $null -eq $property.Value) { continue }
    if ($property.Value -isnot [System.Array]) { throw "Software catalog cannot be used: $list must be an array." }
    foreach ($rule in $property.Value) { Assert-SoftwareRule -Rule $rule -List $list; $count++ }
  }
  if ($count -eq 0) { throw 'Software catalog cannot be used: it has no Whitelist or Blacklist rule.' }
}

function Load-Catalog {
  [CmdletBinding()]
  param([string]$CatalogPath, [string]$ConfigPath)
  $source = 'CatalogPath'
  $data = Read-RequiredJsonFile -Path $CatalogPath -Label 'Software catalog'
  if ($null -eq $data) {
    $source = 'ConfigPath:Software.CatalogPath'
    $data = Read-ConfiguredCatalog -ConfigPath $ConfigPath -Section 'Software'
  }
  if ($null -eq $data) {
    $source = 'EmbeddedDefault'
    $data = $Script:DefaultCatalogJson | ConvertFrom-Json
  }
  Assert-SoftwareCatalog -Catalog $data
  return (Get-CatalogWrapper -Source $source -Loaded $true -CatalogObject $data)
}

function ConvertTo-SoftwareInventoryItem {
  [CmdletBinding()]
  param([Parameter(Mandatory)]$RegistryValue, [Parameter(Mandatory)]$RegistryKey, [Parameter(Mandatory)][string]$HivePath)
  $properties = $RegistryValue.PSObject.Properties
  $displayNameProperty = $properties['DisplayName']
  if (-not $displayNameProperty) {
    return $null
  }
  $displayName = [string]$displayNameProperty.Value
  if ([string]::IsNullOrWhiteSpace($displayName)) {
    return $null
  }
  if ((Get-SoftwareRegistryInt -Properties $properties -Name 'SystemComponent') -eq 1) {
    return $null
  }
  $parentKeyName = Get-SoftwareRegistryString -Properties $properties -Name 'ParentKeyName'
  if (-not [string]::IsNullOrWhiteSpace($parentKeyName)) {
    return $null
  }
  $releaseType = Get-SoftwareRegistryString -Properties $properties -Name 'ReleaseType'
  if (-not [string]::IsNullOrWhiteSpace($releaseType) -and $releaseType -match 'Update|Hotfix|Security Update') {
    return $null
  }
  return [pscustomobject]@{
    Name = $displayName
    Version = Get-SoftwareRegistryString $properties 'DisplayVersion'
    Publisher = Get-SoftwareRegistryString $properties 'Publisher'
    UninstallString = Get-SoftwareRegistryString $properties 'UninstallString'
    InstallDate = Get-SoftwareRegistryString $properties 'InstallDate'
    Key = [string]$RegistryKey.PSChildName
    HivePath = $HivePath
    Source = 'Registry'
  }
}

function Get-SoftwareRegistryString {
  param($Properties, [string]$Name)
  $property = $Properties[$Name]
  if ($property) {
    return [string]$property.Value
  }
  return ''
}
function Get-SoftwareRegistryInt {
  param($Properties, [string]$Name)
  $property = $Properties[$Name]
  if (-not $property) {
    return 0
  }
  try {
    return [int]$property.Value
  }
  catch {
    return 0
  }
}

function Add-SoftwareSourceProblem {
  param($Problems, [string]$Path, [string]$Message)
  if ($null -ne $Problems) { Add-Finding -FindingList $Problems -Code 'SW-SourceFailed' -Severity 'Medium' -Message "Installed software could not be read from $($Path): $Message" }
}

# A missing key is a normal result; any other error is reported.
function Get-SoftwareRegistryKeys {
  param([string]$Path, $Problems)
  try { return @(Get-ChildItem -Path $Path -ErrorAction Stop) }
  catch {
    if ($_.CategoryInfo.Category -ne 'ObjectNotFound') { Add-SoftwareSourceProblem -Problems $Problems -Path $Path -Message $_.Exception.Message }
    return @()
  }
}

function Get-SoftwareUserSids {
  param([string]$Path, $Problems)
  return @(Get-SoftwareRegistryKeys -Path $Path -Problems $Problems | ForEach-Object { [string]$_.PSChildName } | Where-Object { $_ -match '^S-1-(5-18|5-21-[\d-]+|12-1-[\d-]+)$' })
}

function Get-SoftwareUninstallPaths {
  param($Problems)
  'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'
  'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall'
  foreach ($sid in Get-SoftwareUserSids -Path 'Registry::HKEY_USERS' -Problems $Problems) { "Registry::HKEY_USERS\$sid\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall" }
}

function Get-SoftwareProfileName {
  param([string]$Path, [string]$Sid)
  try { return (Split-Path -Leaf ([string](Get-ItemProperty -LiteralPath "$Path\$Sid" -ErrorAction Stop).ProfileImagePath).Replace('\', '/')) }
  catch { return 'unknown' }
}

# Users who are not signed in have no loaded registry hive, so their own programs cannot be seen.
function Get-SoftwareUncoveredUsers {
  param($Problems)
  $profiles = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList'
  $loaded = @(Get-SoftwareUserSids -Path 'Registry::HKEY_USERS')
  foreach ($sid in Get-SoftwareUserSids -Path $profiles -Problems $Problems) {
    if ($sid -ne 'S-1-5-18' -and $loaded -notcontains $sid) { "$(Get-SoftwareProfileName -Path $profiles -Sid $sid) ($sid)" }
  }
}

function Read-SoftwareUninstallKey {
  param($Key, [string]$HivePath, $Problems)
  try { $value = Get-ItemProperty -LiteralPath $Key.PSPath -ErrorAction Stop }
  catch { Add-SoftwareSourceProblem -Problems $Problems -Path $HivePath -Message $_.Exception.Message; return $null }
  if (-not $value) { return $null }
  return (ConvertTo-SoftwareInventoryItem -RegistryValue $value -RegistryKey $Key -HivePath $HivePath)
}

function Get-InstalledSoftware {
  [CmdletBinding()]
  param([AllowNull()][AllowEmptyCollection()][System.Collections.Generic.List[object]]$Problems)
  $dedup = @{}
  foreach ($path in Get-SoftwareUninstallPaths -Problems $Problems) {
    foreach ($key in Get-SoftwareRegistryKeys -Path $path -Problems $Problems) {
      $item = Read-SoftwareUninstallKey -Key $key -HivePath $path -Problems $Problems
      if ($null -eq $item) { continue }
      $identity = '{0}||{1}||{2}' -f $item.Name, $item.Version, $item.Publisher
      if (-not $dedup.ContainsKey($identity)) { $dedup[$identity] = $item }
    }
  }
  return @($dedup.Values | Sort-Object Name, Version)
}

function Test-SoftwareRuleMatch {
  [CmdletBinding()]
  [OutputType([bool])]
  param([Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Rules, [Parameter(Mandatory)][string]$Name, [AllowEmptyString()][string]$Publisher)
  foreach ($rule in $Rules) {
    $nameRegex = [string](Get-OptionalProperty -Object $rule -Name 'NameRegex')
    $vendorRegex = [string](Get-OptionalProperty -Object $rule -Name 'VendorRegex')
    $nameMatches = [string]::IsNullOrWhiteSpace($nameRegex) -or $Name -match $nameRegex
    $publisherMatches = [string]::IsNullOrWhiteSpace($vendorRegex) -or $Publisher -match $vendorRegex
    if ($nameMatches -and $publisherMatches) {
      return $true
    }
  }
  return $false
}

function Test-SoftwareCompliance {
  [CmdletBinding()]
  param([Parameter(Mandatory)]$Inventory, [Parameter(Mandatory)]$Catalog)
  $blacklisted = [System.Collections.Generic.List[object]]::new()
  $whitelisted = [System.Collections.Generic.List[object]]::new()
  $unknown = [System.Collections.Generic.List[object]]::new()
  foreach ($software in $Inventory) {
    $name = [string]$software.Name
    $publisher = [string]$software.Publisher
    $allow = Test-SoftwareRuleMatch -Rules @($Catalog.Whitelist) -Name $name -Publisher $publisher
    $deny = Test-SoftwareRuleMatch -Rules @($Catalog.Blacklist) -Name $name -Publisher $publisher
    if ($deny) {
      $blacklisted.Add($software)
    }
    elseif ($allow) {
      $whitelisted.Add($software)
    }
    else {
      $unknown.Add($software)
    }
  }
  return [pscustomobject]@{ Blacklisted = $blacklisted.ToArray()
    Whitelisted = $whitelisted.ToArray()
    Unknown = $unknown.ToArray()
  }
}

function Get-AuditStatus {
  [CmdletBinding()]
  param([Parameter(Mandatory)][int]$BlacklistedCount, [Parameter(Mandatory)][int]$UnknownCount, [int]$ProblemCount = 0)
  if ($BlacklistedCount -gt 0) {
    return [pscustomobject]@{ EventId = 4902
      Level = 'Error'
    }
  }
  if ($UnknownCount -gt 0 -or $ProblemCount -gt 0) {
    return [pscustomobject]@{ EventId = 4901
      Level = 'Warning'
    }
  }
  return [pscustomobject]@{ EventId = 4900
    Level = 'Information'
  }
}

function Get-SummaryLines {
  [CmdletBinding()]
  param([Parameter(Mandatory)][int]$Total, [Parameter(Mandatory)][int]$Whitelisted, [Parameter(Mandatory)][int]$Unknown, [Parameter(Mandatory)][int]$Blacklisted, [Parameter(Mandatory)]$Audit)
  $lines = [System.Collections.Generic.List[string]]::new()
  $lines.Add(('Total={0}; Whitelisted={1}; Unknown={2}; Blacklisted={3}' -f $Total, $Whitelisted, $Unknown, $Blacklisted))
  if ($Blacklisted -gt 0) {
    $lines.Add('Blacklisted: ' + ((@($Audit.Blacklisted).Name | Sort-Object) -join '; '))
  }
  if ($Unknown -gt 0) {
    $lines.Add('Unknown: ' + ((@($Audit.Unknown).Name | Sort-Object) -join '; '))
  }
  return , $lines.ToArray()
}

function Get-SoftwareAuditFindings {
  [CmdletBinding()]
  param([Parameter(Mandatory)]$Audit, [AllowEmptyCollection()][string[]]$UsersNotCovered = @())
  foreach ($software in @($Audit.Blacklisted)) {
    [pscustomobject]@{ Code = 'SW-Blacklisted'; Severity = 'High'; Message = "Blacklisted software installed: $($software.Name) $($software.Version)".TrimEnd() }
  }
  $unknown = @($Audit.Unknown | ForEach-Object { $_.Name })
  if ($unknown.Count -gt 0) {
    [pscustomobject]@{ Code = 'SW-Unknown'; Severity = 'Low'; Message = "$($unknown.Count) installed programs match neither list."; Names = $unknown }
  }
  if ($UsersNotCovered.Count -gt 0) {
    [pscustomobject]@{ Code = 'SW-UsersNotCovered'; Severity = 'Info'; Message = "Programs installed only for these users were not checked, because their registry hive is not loaded: $($UsersNotCovered -join '; ')" }
  }
}

function New-SoftwareAuditResult {
  [CmdletBinding()]
  param([Parameter(Mandatory)][AllowEmptyCollection()]$Inventory, [Parameter(Mandatory)]$Audit, [Parameter(Mandatory)]$Catalog, [bool]$EventSourceReady,
    [AllowEmptyCollection()][object[]]$Problems = @(), [AllowEmptyCollection()][string[]]$UsersNotCovered = @())
  $total = [int]@($Inventory).Count
  $blacklisted = [int]@($Audit.Blacklisted).Count
  $whitelisted = [int]@($Audit.Whitelisted).Count
  $unknown = [int]@($Audit.Unknown).Count
  $status = Get-AuditStatus -BlacklistedCount $blacklisted -UnknownCount $unknown -ProblemCount $Problems.Count
  $summary = Get-SummaryLines -Total $total -Whitelisted $whitelisted -Unknown $unknown -Blacklisted $blacklisted -Audit $Audit
  return [pscustomobject]@{
    Time = (Get-Date).ToString('s')
    Host = [string]$env:COMPUTERNAME
    Catalog = $Catalog
    EventSource = [pscustomobject]@{ Name = [string]$Script:EventSourceName
      Ready = $EventSourceReady
    }
    Status = $status
    Total = $total
    CountWhitelisted = $whitelisted
    CountUnknown = $unknown
    CountBlacklisted = $blacklisted
    Summary = @($summary)
    Findings = @($Problems) + @(Get-SoftwareAuditFindings -Audit $Audit -UsersNotCovered $UsersNotCovered)
    UsersNotCovered = @($UsersNotCovered)
    Whitelisted = @($Audit.Whitelisted)
    Blacklisted = @($Audit.Blacklisted)
    Unknown = @($Audit.Unknown)
  }
}

function Write-SoftwareAuditState {
  [CmdletBinding()]
  param([Parameter(Mandatory)]$Result, [string]$StatePath)
  if ([string]::IsNullOrWhiteSpace($StatePath) -or $WhatIfPreference) {
    return
  }
  try {
    Save-Json -InputObject $Result -Path $StatePath -Depth 7
  }
  catch {
    $Result.Findings = @($Result.Findings) + [pscustomobject]@{ Code = 'SW-StateNotWritten'; Severity = 'Medium'; Message = "The result file was not written to $($StatePath): $($_.Exception.Message)" }
  }
}

function Write-SoftwareAuditConsole {
  [CmdletBinding()]
  param([Parameter(Mandatory)]$Result)
  $summaryObject = [pscustomobject]@{ ComputerName = [string]$Result.Host
    Timestamp = Get-Date
  }
  Write-ConsoleSummary -Summary $summaryObject -Findings ([System.Collections.ArrayList]::new()) -CustomFields ([ordered]@{
      Catalog = [string]$Result.Catalog.Meta.Source
      Status = '{0} ({1})' -f $Result.Status.EventId, $Result.Status.Level
      Total = $Result.Total
      Whitelisted = $Result.CountWhitelisted
      Unknown = $Result.CountUnknown
      Blacklisted = $Result.CountBlacklisted
      UsersNotCovered = @($Result.UsersNotCovered).Count
    })
  Write-UiLine ''
  Write-UiLine 'Summary:' -ForegroundColor 'Gray'
  foreach ($line in @($Result.Summary)) {
    Write-UiLine ('  ' + [string]$line) -ForegroundColor 'Gray'
  }
  $blacklistedNames = @($Result.Blacklisted | ForEach-Object { $_.Name } | Sort-Object)
  $unknownNames = @($Result.Unknown | ForEach-Object { $_.Name } | Sort-Object)
  Write-UiLine ''
  Write-ConsoleList -Header 'Blacklisted items:' -Items $blacklistedNames -HeaderColor 'Red' -ItemColor 'Red' -MaxItems 20
  Write-ConsoleList -Header 'Unknown items:' -Items $unknownNames -HeaderColor 'Yellow' -ItemColor 'Yellow' -MaxItems 20
}

function Write-SoftwareAuditFailure {
  [CmdletBinding()]
  param([Parameter(Mandatory)]$ErrorRecord, [string]$Code = 'SW-AuditFailed')
  $message = [string]('SW Inventory Error: ' + $ErrorRecord.Exception.Message)
  Write-HealthEvent -Id 4902 -Msg $message -Level 'Error' -Source $Script:EventSourceName -LogName $Script:EventLogName
  Write-ConsoleBanner -Title 'Software Audit (FAILED)' -Color 'Red'
  Write-UiLine ('Error: {0}' -f $message) -ForegroundColor 'Red'
  if ($ErrorRecord.InvocationInfo) {
    Write-UiLine ('Line:    {0}' -f $ErrorRecord.InvocationInfo.ScriptLineNumber) -ForegroundColor 'DarkGray'
    Write-UiLine ('Cmd:     {0}' -f $ErrorRecord.InvocationInfo.Line.Trim()) -ForegroundColor 'DarkGray'
  }
  Write-UiLine ''
  return [pscustomobject]@{ Message = $message
    Findings = @([pscustomobject]@{ Code = $Code
        Severity = 'High'
        Message = $message
      })
  }
}

function New-SoftwareAuditCompletion {
  [CmdletBinding()]
  param($Result, [AllowEmptyCollection()][object[]]$Findings, [string]$RuntimeError)
  $failed = [bool]$RuntimeError -or ($Result -and $Result.CountBlacklisted -gt 0)
  $token = Get-OpenFindingResultToken -Findings $Findings -Strict:$Strict -Failed:$failed
  $summary = if ($Result) {
    $Result
  }
  else {
    [pscustomobject]@{ ComputerName = $env:COMPUTERNAME
      Timestamp = Get-Date
      Error = $RuntimeError
    }
  }
  return [pscustomobject]@{ ResultToken = $token
    Summary = $summary
    Findings = @($Findings)
  }
}

# An empty inventory is not plausible on Windows, so it is an error and never a clean result.
function Invoke-SoftwareInventoryAudit {
  param($Catalog, [bool]$EventSourceReady)
  $problems = [System.Collections.Generic.List[object]]::new()
  $inventory = @(Get-InstalledSoftware -Problems $problems)
  if ($inventory.Count -eq 0) { throw ('No installed software could be read from the registry. ' + ($problems | Select-Object -First 1 | ForEach-Object { $_.Message })) }
  $audit = Test-SoftwareCompliance -Inventory $inventory -Catalog $Catalog
  $users = @(Get-SoftwareUncoveredUsers -Problems $problems)
  return (New-SoftwareAuditResult -Inventory $inventory -Audit $audit -Catalog $Catalog -EventSourceReady $EventSourceReady -Problems $problems.ToArray() -UsersNotCovered $users)
}

function Invoke-SoftwareAudit {
  [CmdletBinding()]
  param()
  $eventSourceReady = Ensure-EventSource -Source $Script:EventSourceName -LogName $Script:EventLogName -Mode $Mode -WhatIf:$WhatIfPreference
  $result = $null
  $findings = @()
  $runtimeError = $null
  $code = 'SW-CatalogUnusable'
  try {
    $catalog = Load-Catalog -CatalogPath $CatalogPath -ConfigPath $ConfigPath
    $code = 'SW-AuditFailed'
    $result = Invoke-SoftwareInventoryAudit -Catalog $catalog -EventSourceReady $eventSourceReady
    Write-SoftwareAuditState -Result $result -StatePath $StatePath
    $findings = @($result.Findings)
    Write-HealthEvent -Id $result.Status.EventId -Msg ([string](@($result.Summary) -join "`r`n")) -Level $result.Status.Level -Source $Script:EventSourceName -LogName $Script:EventLogName
    Write-SoftwareAuditConsole -Result $result
  }
  catch {
    $failure = Write-SoftwareAuditFailure -ErrorRecord $_ -Code $code
    $runtimeError = $failure.Message
    $findings = @($failure.Findings)
  }
  return (New-SoftwareAuditCompletion -Result $result -Findings $findings -RuntimeError $runtimeError)
}
