<#
.SYNOPSIS
Loads and checks the IOC catalog.

.DESCRIPTION
A catalog that was asked for but cannot be used stops the sweep before it reads or changes anything.
#>

# Required properties of a rule, whether a hash or signer is needed for it to match, and the actions it may ask for.
$script:IocRuleShape = @{
  Files          = @{ Required = 'Path'; Identity = $true; Actions = $null }
  FileGlobs      = @{ Required = 'Glob'; Identity = $true; Actions = $null }
  Registry       = @{ Required = 'Path'; Identity = $false; Actions = @('', 'report', 'neutralize') }
  Services       = @{ Required = 'Name'; Identity = $false; Actions = @('', 'report', 'stop', 'disable') }
  ScheduledTasks = @{ Required = 'Regex'; Identity = $false; Actions = @('', 'report', 'disable') }
  Processes      = @{ Required = 'ImageRegex'; Identity = $false; Actions = $null }
}
$script:IocSections = @('Files', 'FileGlobs', 'Registry', 'Services', 'ScheduledTasks', 'Processes', 'IPs', 'Domains')

function Get-IocCatalogInput {
  param([string]$CatalogPath, [string]$ConfigPath)
  $data = Read-RequiredJsonFile -Path $CatalogPath -Label 'IOC catalog'
  if ($null -ne $data) { return [pscustomobject]@{ Data = $data; Source = 'CatalogPath' } }
  $data = Read-ConfiguredCatalog -ConfigPath $ConfigPath -Section 'IOC'
  if ($null -ne $data) { return [pscustomobject]@{ Data = $data; Source = 'Config->IOC.CatalogPath' } }
  return [pscustomobject]@{ Data = [pscustomobject]@{}; Source = 'Default' }
}

function Assert-IocRule {
  param($Entry, [string]$Section)
  if ($Section -in 'IPs', 'Domains') {
    if ($Entry -isnot [string] -or [string]::IsNullOrWhiteSpace($Entry)) { throw "IOC catalog cannot be used: $Section must contain only non-empty strings." }
    return
  }
  $shape = $script:IocRuleShape[$Section]
  if ([string]::IsNullOrWhiteSpace([string](Get-ObjPropValue $Entry $shape.Required))) { throw "IOC catalog cannot be used: a $Section rule has no $($shape.Required)." }
  if ($shape.Identity) { Assert-IocFileRule -Entry $Entry -Section $Section -Property $shape.Required }
  Assert-IocRuleAction -Entry $Entry -Section $Section -Allowed $shape.Actions
}

function Assert-IocFileRule {
  param($Entry, [string]$Section, [string]$Property)
  if (-not ((Get-ObjPropValue $Entry 'Sha256') -or (Get-ObjPropValue $Entry 'Signer'))) { throw "IOC catalog cannot be used: a $Section rule needs Sha256 or Signer, otherwise it can never match." }
  $path = Expand-Env ([string](Get-ObjPropValue $Entry $Property))
  # A catalog cannot choose network folders: an elevated sweep would sign in to the server it names.
  if (-not (Test-LocalCatalogPath -Path $path)) { throw "IOC catalog cannot be used: a $Section rule needs a full path on a local drive: $path" }
  # Only the file name of a glob is matched against a pattern.
  if ($Section -eq 'FileGlobs' -and (Split-Path $path -Parent) -match '[*?]') { throw "IOC catalog cannot be used: a $Section rule may use wildcards only in the file name: $path" }
}

function Assert-IocRuleAction {
  param($Entry, [string]$Section, $Allowed)
  $action = [string](Get-ObjPropValue $Entry 'Action')
  if ($null -ne $Allowed -and $action -notin $Allowed) { throw "IOC catalog cannot be used: unknown $Section action '$action'." }
  if ($Section -eq 'Registry' -and [string](Get-ObjPropValue $Entry 'Path') -notmatch '^(HK(LM|CU|U|CR|CC):\\|(Registry::)?HKEY_)') { throw 'IOC catalog cannot be used: a Registry rule path must start with a hive such as HKLM:\.' }
}

function Get-IocSectionEntries {
  param($Data, [string]$Section)
  # Read through PSObject: returning the value from a function would unroll a one-element array.
  $property = $Data.PSObject.Properties[$Section]
  if (-not $property -or $null -eq $property.Value) { return ,@() }
  if ($property.Value -isnot [System.Array]) { throw "IOC catalog cannot be used: $Section must be an array." }
  foreach ($entry in $property.Value) { Assert-IocRule -Entry $entry -Section $Section }
  return ,$property.Value
}

function Import-IocCatalog {
  param([string]$CatalogPath, [string]$ConfigPath)
  $source = Get-IocCatalogInput -CatalogPath $CatalogPath -ConfigPath $ConfigPath
  $catalog = [ordered]@{ Proof = (Get-ObjPropValue $source.Data 'Proof'); EvidenceDir = (Get-ObjPropValue $source.Data 'EvidenceDir') }
  foreach ($section in $script:IocSections) { $catalog[$section] = Get-IocSectionEntries -Data $source.Data -Section $section }
  return [pscustomobject]@{ Catalog = [pscustomobject]$catalog; Source = $source.Source }
}

function Get-IocIndicatorCount {
  param($Catalog)
  $total = 0
  foreach ($section in $script:IocSections) { $total += @($Catalog.$section).Count }
  return $total
}

# Compiles catalog regexes with length and execution-time bounds so hostile or
# accidental patterns cannot monopolize an endpoint sweep. Windows paths are not case-sensitive.
function New-IocRegex {
  param([Parameter(Mandatory)][string]$Pattern, [Parameter(Mandatory)][string]$Label)
  if ($Pattern.Length -gt 1024) { throw "IOC $Label regex exceeds the 1024-character limit." }
  $options = [System.Text.RegularExpressions.RegexOptions]'CultureInvariant, IgnoreCase'
  try { return New-Object System.Text.RegularExpressions.Regex($Pattern, $options, ([TimeSpan]::FromMilliseconds(250))) }
  catch { throw "IOC $Label regex is invalid: $($_.Exception.Message)" }
}

# Precompiles each supported rule exactly once and enforces per-source limits
# before any Windows evidence collection starts.
function Initialize-IocRegexRules {
  param([Parameter(Mandatory)]$Catalog)
  $groups = @(@{ Name = 'Registry'; Property = 'DataRegex'; Compiled = '__IocDataRegex' }, @{ Name = 'Services'; Property = 'ImagePathRegex'; Compiled = '__IocImagePathRegex' }, @{ Name = 'ScheduledTasks'; Property = 'Regex'; Compiled = '__IocTaskRegex' }, @{ Name = 'Processes'; Property = 'ImageRegex'; Compiled = '__IocImageRegex' })
  foreach ($group in $groups) {
    $entries = @($Catalog.($group.Name))
    if ($entries.Count -gt 256) { throw "IOC $($group.Name) supports at most 256 rules." }
    foreach ($entry in $entries) { Add-IocCompiledRegex -Entry $entry -Group $group }
  }
}

function Add-IocCompiledRegex {
  param($Entry, [hashtable]$Group)
  $pattern = [string](Get-ObjPropValue $Entry $Group.Property)
  if ($pattern) { Add-Member -InputObject $Entry -MemberType NoteProperty -Name $Group.Compiled -Value (New-IocRegex -Pattern $pattern -Label "$($Group.Name).$($Group.Property)") -Force }
}
