#requires -version 5.1
<#
.SYNOPSIS
  Judges Defender allowlist entries and compares them.
.DESCRIPTION
  Paths are judged and compared in one spelling, so another spelling of a system folder does not pass the filter.
#>

function Get-AllowlistCanonicalPath {
  param([string]$Text)
  $s = ([Environment]::ExpandEnvironmentVariables($Text.Trim().Trim('"').Trim()) -replace '/', '\').ToLowerInvariant()
  $prefix = [regex]::Match($s, '^\\{0,2}').Value
  $parts = New-Object System.Collections.Generic.List[string]
  foreach ($part in ($s -split '\\+')) {
    if ($part -eq '..') {
      if ($parts.Count -gt 1) { $parts.RemoveAt($parts.Count - 1) }
      continue
    }
    # Windows ignores trailing dots and spaces of a name.
    $name = $part.TrimEnd(' ', '.')
    if ($name) { $parts.Add($name) }
  }
  $path = $prefix + ($parts -join '\')
  if ($path -match '^[a-z]:$') { $path += '\' }
  return $path
}

function Get-AllowlistRiskyRoot {
  $drives = @('c:', ([string]$env:SystemDrive).ToLowerInvariant()) | Where-Object { $_ } | Select-Object -Unique
  foreach ($drive in $drives) {
    foreach ($folder in 'windows', 'program files', 'program files (x86)', 'programdata', 'users', 'documents and settings') {
      "$drive\$folder"
    }
  }
  if ($env:SystemRoot) { Get-AllowlistCanonicalPath -Text $env:SystemRoot }
}

function Test-AllowlistPathRisk {
  param([string]$Text)
  # Relative paths, drive roots, unresolved variables and short names of top-level folders cannot be judged.
  if ($Text -notmatch '^[a-z]:\\' -or $Text -match '^[a-z]:\\$|%[^\\%]+%|^[a-z]:\\[^\\]*~\d') {
    return $true
  }
  foreach ($root in Get-AllowlistRiskyRoot) {
    if ($Text -eq $root -or $Text.StartsWith("$root\")) { return $true }
  }
  return $false
}

function Test-AllowlistSyntaxRisk {
  param([string]$Text)
  return ($Text -match '[\*\?]' -or $Text.StartsWith('\\') -or $Text.StartsWith('\device\'))
}

function Get-AllowlistKey {
  param([string]$Text, [string]$Kind)
  if ($Kind -in 'path', 'cfaapp', 'folder') { return Get-AllowlistCanonicalPath -Text $Text }
  return $Text
}

function Is-RiskyEntry {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory = $true)][string]$Item,
    [ValidateSet('path', 'process', 'ext', 'generic', 'cfaapp', 'folder')][string]$Kind = 'generic'
  )

  $s = Get-AllowlistKey -Text $Item.Trim().ToLowerInvariant() -Kind $Kind

  if (Test-AllowlistSyntaxRisk -Text $s) {
    return $true
  }

  # Protected folders are not filtered like exclusions: protecting a system folder weakens nothing.
  if ($Kind -in @('path', 'cfaapp')) {
    return (Test-AllowlistPathRisk -Text $s)
  }

  if ($Kind -eq 'ext') {
    if ($s -in '.exe', '.dll', '.sys') {
      return $true
    }
  }

  return $false
}

function Diff-Lists {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory = $true)][string]$Name,
    [Parameter(Mandatory = $true)][ValidateSet('path', 'process', 'ext', 'generic', 'cfaapp', 'folder')][string]$Kind,
    [string[]]$Current,
    [object]$Desired
  )

  $cur = @(To-NormList -Input $Current -Kind $Kind)
  $desRaw = @(To-NormList -Input $Desired -Kind $Kind)

  $bad = @($desRaw | Where-Object { Is-RiskyEntry -Item $_ -Kind $Kind })
  $des = @($desRaw | Where-Object { $bad -notcontains $_ })

  $curKeys = @($cur | ForEach-Object { Get-AllowlistKey -Text $_ -Kind $Kind })
  # A rejected entry is still a wanted one, so it is not removed either.
  $wantedKeys = @($desRaw | ForEach-Object { Get-AllowlistKey -Text $_ -Kind $Kind })

  [pscustomobject]@{
    Name = $Name
    Kind = $Kind
    Current = $cur
    Desired = $des
    ToAdd = @($des | Where-Object { $curKeys -notcontains (Get-AllowlistKey -Text $_ -Kind $Kind) })
    ToRemove = @($cur | Where-Object { $wantedKeys -notcontains (Get-AllowlistKey -Text $_ -Kind $Kind) })
    Rejected = $bad
  }
}
