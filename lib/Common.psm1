<#
.SYNOPSIS
Common utility functions shared across all scripts.

.DESCRIPTION
Provides general-purpose helpers for caller variable lookup, admin detection,
directory creation, path sanitization, and property existence checks.
#>

Set-StrictMode -Version Latest
Microsoft.PowerShell.Core\Import-Module ([System.IO.Path]::Combine($PSScriptRoot, 'Validation.psm1'))

<#
.SYNOPSIS
  Retrieves a variable value from a caller scope.
.PARAMETER Name
  Variable name to look up in parent scopes.
#>
function Get-CallerValue {

  [CmdletBinding()]

  param(
    [Parameter(Mandatory)][string]$Name,
    [ValidateRange(1, 10)][int]$ScopeDepth = 3,
    [switch]$IncludeGlobal
  )

  # Ambient remaining callers:
  # - Output.psm1: Write-UiLine reads NoConsole, Quiet,
  #   UseWriteInformation, UseInformationStream, NoColor, UseColor.
  # - Results.psm1: Add-Finding can fall back to caller $Findings.
  # Compatibility limitation: these modules still depend on caller-scope state
  # instead of explicit parameters.
  foreach ($scope in 1..$ScopeDepth) {
    try {
      $var = Get-Variable -Name $Name -Scope $scope -ErrorAction Stop
      return $var.Value
    } catch {
      continue
    }
  }

  if ($IncludeGlobal) {
    try {
      $var = Get-Variable -Name $Name -Scope Global -ErrorAction Stop
      return $var.Value
    } catch {
      return $null
    }
  }

  return $null
}

<#
.SYNOPSIS
  Converts scalar or enumerable input into a mutable ArrayList.
.PARAMETER InputObject
  Object, array, or enumerable collection to copy into the ArrayList.
#>
function ConvertTo-ArrayList {
  [CmdletBinding()]
  param([AllowNull()][object]$InputObject)

  $list = [System.Collections.ArrayList]::new()
  if ($null -eq $InputObject) { return ,$list }

  if ($InputObject -is [System.Collections.IEnumerable] -and $InputObject -isnot [string]) {
    foreach ($item in $InputObject) {
      [void]$list.Add($item)
    }
    return ,$list
  }

  [void]$list.Add($InputObject)
  return ,$list
}

<#
.SYNOPSIS
  Tests whether the current session is running with administrative privileges.
#>
function Test-IsAdmin {
  [CmdletBinding()]
  param()
  try {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p  = New-Object Security.Principal.WindowsPrincipal($id)
    return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
  } catch {
    # On non-Windows platforms (like Mac testing), [Security.Principal.WindowsIdentity] won't work.
    return $false
  }
}

<#
.SYNOPSIS
  Throws if the session is not elevated (Windows only).
.PARAMETER Message
  Error message shown when not running as admin.
#>
function Require-Admin {
  [CmdletBinding()]
  param(
    [string]$Message = 'Administrative privileges are required. Run the script elevated.'
  )
  if (-not (Test-IsAdmin)) {
    # $IsWindows automatic variable only exists in PS Core (6+).
    # PS Desktop (5.1) runs exclusively on Windows, so treat it as always-Windows.
    $isWindowsPlatform = if ($PSVersionTable.PSEdition -eq 'Core') { $IsWindows } else { $true }
    if ($isWindowsPlatform) {
      throw $Message
    } else {
      Write-Warning "Non-Windows OS detected; skipping administrative check for testing: $Message"
    }
  }
}

<#
.SYNOPSIS
  Creates a directory if it does not exist.
.PARAMETER Path
  Directory path to ensure exists.
#>
function Ensure-Directory {
  [OutputType([bool])]
  [CmdletBinding()]
  param([Parameter(Mandatory)][AllowEmptyString()][string]$Path)

  if ([string]::IsNullOrWhiteSpace($Path)) { return $false }
  if (Validation\Test-PathTraversal -Path $Path) {
    Write-Warning "Ensure-Directory: Path must not contain path traversal segments ('..')."
    return $false
  }
  try {
    if (-not (Test-Path -LiteralPath $Path)) {
      [void][System.IO.Directory]::CreateDirectory((Validation\Resolve-FileSystemProviderPath -Path $Path))
    }
    return $true
  } catch {
    Write-Error "Ensure-Directory: Failed to create '$Path': $($_.Exception.Message)"
    return $false
  }
}

<#
.SYNOPSIS
  Creates the parent directory for a file path if it does not exist.
.PARAMETER FilePath
  File path whose parent directory should be ensured.
#>
function Ensure-DirectoryForFile {
  [OutputType([bool])]
  [CmdletBinding()]
  param([Parameter(Mandatory)][AllowEmptyString()][string]$FilePath)

  $dir = Split-Path -Path $FilePath -Parent
  if ([string]::IsNullOrWhiteSpace($dir)) { return $false }
  return (Ensure-Directory -Path $dir)
}

<#
.SYNOPSIS
  Expands environment variables and normalizes a path, rejecting traversal.
.PARAMETER Path
  Raw path string to sanitize.
.PARAMETER MustExist
  When set, returns $null if the resolved path does not exist on disk.
#>
function Resolve-ExistingSanitizedPath {
  param([Parameter(Mandatory)][string]$Path)

  if (-not (Test-Path -LiteralPath $Path)) { return $null }
  $resolved = Validation\Resolve-FileSystemProviderPath -Path $Path
  if (Validation\Test-PathTraversal -Path $resolved) { return $null }
  return $resolved
}

function Sanitize-Path {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)][AllowNull()][AllowEmptyString()][string]$Path,
    [switch]$MustExist
  )

  if ([string]::IsNullOrWhiteSpace($Path)) { return $null }

  try {
    # Expand environment variables first
    $expanded = [Environment]::ExpandEnvironmentVariables($Path)
    if ([string]::IsNullOrWhiteSpace($expanded)) { return $null }

    if (Validation\Test-PathTraversal -Path $expanded) {
      Write-Warning "Path traversal not allowed: path rejected."
      return $null
    }

    if ($MustExist) { return (Resolve-ExistingSanitizedPath -Path $expanded) }

    # Normalize and resolve full path; GetFullPath can throw on invalid chars
    return (Validation\Resolve-FileSystemProviderPath -Path $expanded)
  } catch {
    Write-Verbose ("Path sanitization failed for '{0}': {1}" -f $Path,$_.Exception.Message)
    return $null
  }
}

<#
.SYNOPSIS
  Tests whether an object has a named property.
.PARAMETER Object
  Object to inspect.
.PARAMETER Name
  Property name to check for.
#>
function Has-Property {
  param([object]$Object, [string]$Name)
  if ($null -eq $Object) { return $false }
  if ($Object -is [System.Collections.IDictionary]) {
    return $Object.Contains($Name)
  }
  return $null -ne $Object.PSObject.Properties[$Name]
}

<#
.SYNOPSIS
  Reads an optional property without failing under strict mode.
.DESCRIPTION
  Returns the default when the object is null, the property is missing, or its value is null.
  Arrays are enumerated as usual, so wrap the call in @() when an array is expected.
.PARAMETER Object
  Object or dictionary to read.
.PARAMETER Name
  Property name.
.PARAMETER Default
  Value for a missing property.
#>
function Get-OptionalProperty {
  [CmdletBinding()]
  param([AllowNull()][object]$Object, [Parameter(Mandatory)][string]$Name, [AllowNull()][object]$Default = $null)

  if (-not (Has-Property -Object $Object -Name $Name)) { return $Default }
  $value = if ($Object -is [System.Collections.IDictionary]) { $Object[$Name] } else { $Object.$Name }
  if ($null -eq $value) { return $Default }
  return $value
}

<#
.SYNOPSIS
  Resolves an ACL identity (SID, account name or NTAccount) to its SID string.
.DESCRIPTION
  Shared by the Sysmon updater and drift sensor state ACL checks. Throws when the identity cannot be translated to a SID.
.PARAMETER IdentityReference
  A SecurityIdentifier, NTAccount or account-name string.
#>
function ConvertTo-TrustedStateSidValue {
  param([Parameter(Mandatory)]$IdentityReference)
  try {
    if ($IdentityReference -is [Security.Principal.SecurityIdentifier]) { return $IdentityReference.Value }
    if ($IdentityReference -is [string]) {
      $IdentityReference = New-Object Security.Principal.NTAccount($IdentityReference)
    }
    return $IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value
  } catch { throw "State ACL contains an identity that cannot be resolved to a SID: $IdentityReference" }
}

<#
.SYNOPSIS
  Replaces characters that are invalid in file names with underscores.
.PARAMETER Name
  The candidate file name to sanitize.
#>
function Get-SafeFileName {
  [CmdletBinding()]
  param([Parameter(Mandatory)][string]$Name)
  return ($Name -replace '[<>:"/\\|?*\x00-\x1F]', '_')
}

<#
.SYNOPSIS
  Resolves an output destination without granting configuration data path authority.
.DESCRIPTION
  Keeps an explicit operator-supplied path authoritative, otherwise returns the
  fixed built-in default. A differing path from configuration or catalog data is
  ignored with a warning because those inputs are untrusted.
#>
function Resolve-OperatorControlledOutputPath {
  [CmdletBinding()]
  param(
    [AllowNull()][string]$ExplicitPath,
    [AllowNull()][string]$DefaultPath,
    [AllowNull()]$ConfiguredPath,
    [Parameter(Mandatory)][string]$SettingName,
    [ValidateSet('config', 'catalog')][string]$InputKind = 'config'
  )

  $configuredText = if ($null -eq $ConfiguredPath) { $null } else { [string]$ConfiguredPath }
  if (-not [string]::IsNullOrWhiteSpace($configuredText) -and $configuredText -ne $DefaultPath) {
    Write-Warning ("Ignoring {0} {1}; provide the output location explicitly or use the built-in destination." -f $InputKind, $SettingName)
  }
  if (-not [string]::IsNullOrWhiteSpace($ExplicitPath)) { return [string]$ExplicitPath }
  if (-not [string]::IsNullOrWhiteSpace($DefaultPath)) { return [string]$DefaultPath }
  return $null
}

<#
.SYNOPSIS
  Resolves the repository root used by a standalone tool.
.DESCRIPTION
  Preserves an explicit root while deriving the parent of the executing tool
  when no root was supplied, and rejects non-directory results.
#>
function Resolve-ToolRepositoryRoot {
  [CmdletBinding()]
  param([string]$RootPath = '', [string]$InvocationPath = '', [string]$FallbackPath = '')

  if ([string]::IsNullOrWhiteSpace($RootPath)) {
    $scriptPath = if ($InvocationPath) { $InvocationPath } else { $FallbackPath }
    $scriptDirectory = if (Test-Path -LiteralPath $scriptPath -PathType Container) { $scriptPath } else { Split-Path -Parent $scriptPath }
    $RootPath = Join-Path $scriptDirectory '..'
  }
  $resolved = (Resolve-Path -LiteralPath $RootPath -ErrorAction Stop).Path
  if (-not (Test-Path -LiteralPath $resolved -PathType Container)) { throw "Repository root is not a directory: $resolved" }
  return $resolved
}

Export-ModuleMember -Function `
  Get-CallerValue, `
  ConvertTo-ArrayList, `
  Test-IsAdmin, `
  Require-Admin, `
  Ensure-Directory, `
  Ensure-DirectoryForFile, `
  Sanitize-Path, `
  Has-Property, `
  Get-OptionalProperty, `
  ConvertTo-TrustedStateSidValue, `
  Get-SafeFileName, `
  Resolve-OperatorControlledOutputPath, `
  Resolve-ToolRepositoryRoot
