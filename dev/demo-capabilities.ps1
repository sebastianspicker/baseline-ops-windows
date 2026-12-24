<#
.SYNOPSIS
Writes the capability bars and index into the browser tour.

.DESCRIPTION
Takes each capability's modes from the launcher's catalog and its purpose from
the table in scripts/README.md, so the tour states what the shipped scripts do.
Replaces the generated blocks in docs/demo/index.html. With -Check it changes
nothing and fails when those blocks are stale.
#>

[CmdletBinding()]
param([switch]$Check)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$root = Split-Path -Parent $PSScriptRoot
$pagePath = Join-Path $root 'docs/demo/index.html'
$scriptUrl = 'https://github.com/sebastianspicker/baseline-ops-windows/blob/main/'
Import-Module (Join-Path $root 'tools/Launcher.Core.psm1') -Force

function Get-CapabilityPurpose {
  <#
  .SYNOPSIS
  Maps each script name to its purpose in scripts/README.md.
  .DESCRIPTION
  Reads the endpoint catalog table and drops Markdown code marks.
  #>
  $purposes = @{}
  $catalog = Get-Content -LiteralPath (Join-Path $root 'scripts/README.md') -Raw -Encoding UTF8
  foreach ($row in [regex]::Matches($catalog, '(?m)^\| `(?<name>(?!00-)\d{2}-[^`]+\.ps1)` \| (?<purpose>.+?) \|\s*$')) {
    $purposes[$row.Groups['name'].Value] = $row.Groups['purpose'].Value.Replace('`', '')
  }
  return $purposes
}

function ConvertTo-CapabilityBar {
  <#
  .SYNOPSIS
  Renders one capability as a bar that links to its index row.
  .DESCRIPTION
  Bars of capabilities that implement Remediate carry the class that lowers them.
  #>
  param([Parameter(Mandatory)]$Capability)
  $class = if ($Capability.CanChange) { ' class="drops"' } else { '' }
  $label = if ($Capability.CanChange) { 'can also change settings' } else { 'audit only' }
  return '            <li{0}><a href="#cap-{1}" aria-label="{1} {2}, {3}">{1}</a></li>' -f $class, $Capability.Number, $Capability.Title, $label
}

function ConvertTo-CapabilityRow {
  <#
  .SYNOPSIS
  Renders one capability as an index row.
  .DESCRIPTION
  Links to the script on GitHub and keeps the launcher's wording for modes.
  #>
  param([Parameter(Mandatory)]$Capability)
  $path = 'scripts/{0}' -f $Capability.Name
  return @(
    '                <tr id="cap-{0}" data-modes="{1}">' -f $Capability.Number, $Capability.Modes
    '                  <td>{0}</td>' -f $Capability.Number
    '                  <th scope="row"><a data-doc="{0}" href="{1}{0}">{2}</a></th>' -f $path, $scriptUrl, $Capability.Title
    '                  <td>{0}</td>' -f [System.Net.WebUtility]::HtmlEncode($Capability.Purpose)
    '                  <td>{0}</td>' -f $Capability.Modes
    '                </tr>'
  ) -join "`n"
}

function Set-GeneratedBlock {
  <#
  .SYNOPSIS
  Replaces the text between one pair of generated-block markers.
  .DESCRIPTION
  Fails when the page does not contain exactly one such block.
  #>
  param([Parameter(Mandatory)][string]$Page, [Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][string[]]$Lines)
  $pattern = [regex]('(?s)(?<open><!-- {0}:start[^>]*-->\n).*?(?<close>[ ]*<!-- {0}:end -->)' -f $Name)
  if ($pattern.Matches($Page).Count -ne 1) { throw "The page needs exactly one '$Name' block." }
  $body = ($Lines -join "`n") + "`n"
  return $pattern.Replace($Page, { param($match) $match.Groups['open'].Value + $body + $match.Groups['close'].Value })
}

$purposes = Get-CapabilityPurpose
$capabilities = @([LauncherCatalogDiscovery]::Discover($root) | ForEach-Object {
    if (-not $purposes.ContainsKey($_.Name)) { throw "scripts/README.md has no purpose for $($_.Name)." }
    [pscustomobject]@{
      Number    = $_.Number
      Name      = $_.Name
      Title     = $_.Name -replace '^\d{2}-|\.ps1$', ''
      Purpose   = $purposes[$_.Name]
      Modes     = $_.SupportedModes
      CanChange = $_.SupportedModes -match 'Remediate'
    }
  })
if ($capabilities.Count -ne $purposes.Count) { throw "The launcher finds $($capabilities.Count) capabilities, scripts/README.md lists $($purposes.Count)." }

$utf8 = New-Object System.Text.UTF8Encoding($false)
$current = [System.IO.File]::ReadAllText($pagePath, $utf8).Replace("`r`n", "`n")
$page = Set-GeneratedBlock -Page $current -Name 'capability-bars' -Lines @($capabilities | ForEach-Object { ConvertTo-CapabilityBar -Capability $_ })
$page = Set-GeneratedBlock -Page $page -Name 'capability-rows' -Lines @($capabilities | ForEach-Object { ConvertTo-CapabilityRow -Capability $_ })
$changing = @($capabilities | Where-Object CanChange).Count
$page = Set-GeneratedBlock -Page $page -Name 'capability-key' -Lines @(
  '          <p><strong>On the line: {0} audit only.</strong> They read the machine and change no settings.</p>' -f ($capabilities.Count - $changing)
  '          <p><strong>Below the line: {0} can also change settings,</strong> but only when you run them with <code>-Mode Remediate</code>.</p>' -f $changing
)

if ($Check) {
  if ($page -cne $current) { throw 'The capability index in docs/demo/index.html is stale. Run dev/demo-capabilities.ps1.' }
  Write-Output "The tour's capability index matches $($capabilities.Count) scripts."
} else {
  [System.IO.File]::WriteAllText($pagePath, $page, $utf8)
  Write-Output "Updated $($capabilities.Count) capabilities in docs/demo/index.html."
}
