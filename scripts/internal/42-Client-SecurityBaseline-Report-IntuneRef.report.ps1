<#
.SYNOPSIS
Private summary, export and console presentation for the client security baseline report.

.DESCRIPTION
Builds the capability 42 summary, writes the optional CSV files and prints the console blocks.
#>

function Get-BaselineSummary {
  param([object[]]$Rows, [object]$RefInfo, [System.Collections.IDictionary]$SourceStatus, [string]$ReferencePath)

  $reasons = @(
    if ($RefInfo.Error) { "Reference JSON failed: $($RefInfo.Error)" }
    if ($SourceStatus.DeviceGuard.Succeeded -eq $false) { "DeviceGuard source failed: $($SourceStatus.DeviceGuard.Error)" }
    if ($SourceStatus.FirewallProfile.Succeeded -eq $false) { "Firewall profile source failed: $($SourceStatus.FirewallProfile.Error)" }
  )
  $summary = [pscustomobject]@{
    ComputerName = $env:COMPUTERNAME
    Timestamp    = (Get-Date)
    Rows         = $Rows.Count
    ReferenceJsonPath  = if ($ReferencePath) { '[configured path]' } else { $null }
    ReferenceLoaded    = $RefInfo.Loaded
    ReferenceLoadError = $RefInfo.Error
    Partial            = ($reasons.Count -gt 0)
    PartialReasons     = $reasons
    SourceStatus       = [pscustomobject]@{
      Reference       = [pscustomobject]@{ Requested = [bool]$ReferencePath; Loaded = $RefInfo.Loaded; Error = $RefInfo.Error }
      DeviceGuard     = [pscustomobject]$SourceStatus.DeviceGuard
      FirewallProfile = [pscustomobject]$SourceStatus.FirewallProfile
    }
  }
  $summary.PSObject.TypeNames.Insert(0, 'BaselineReport.Summary')
  return $summary
}

function Export-BaselineReport {
  param([object]$Summary, [object[]]$Rows, [string]$Path)

  try {
    $folder = Split-Path -Path $Path -Parent
    if (-not $folder) { $folder = (Get-Location).Path }
    Save-Csv -InputObject @($Summary) -Path $Path
    $base = [IO.Path]::GetFileNameWithoutExtension($Path)
    Save-Csv -InputObject $Rows -Path (Join-Path $folder ($base + '_sections.csv'))
  } catch {
    Add-Finding -FindingList $script:Findings -Code 'BASELINE-ExportFailed' -Severity 'Medium' `
      -Message ("CSV export failed: {0}" -f $_.Exception.Message)
  }
}

function Write-BaselineGuardBlock {
  param([object[]]$Rows)

  $runtime = $Rows | Where-Object { $_.Section -eq 'CredentialGuard/VBS' -and $_.Source -eq 'Runtime' } | Select-Object -First 1
  $cim = $Rows | Where-Object { $_.Section -eq 'DeviceGuardStatus(CIM)' } | Select-Object -First 1
  $vbsValue = $cim.VirtualizationBasedSecurityStatus
  $running = Resolve-CredentialGuardRunningText -SecurityServicesRunning $cim.SecurityServicesRunning
  $runningLevel = if ($running -eq 'Running') { 'Good' } else { 'Warn' }

  Write-UiHeader -Title 'VBS / Credential Guard'
  Write-KeyValue -Key 'VBS intent (registry)' -Value (ConvertTo-DisplayString $runtime.EnableVirtualizationBasedSecurity) -Level (Get-LevelForMatch $runtime.Match_EnableVirtualizationBasedSecurity)
  Write-KeyValue -Key 'CG intent (registry)'  -Value (ConvertTo-DisplayString $runtime.LsaCfgFlags) -Level (Get-LevelForMatch $runtime.Match_LsaCfgFlags)
  Write-KeyValue -Key 'VBS status (CIM)'      -Value ("{0} ({1})" -f (ConvertTo-DisplayString $vbsValue), (Resolve-VbsStatusText -Value $vbsValue)) -Level 'Info'
  Write-KeyValue -Key 'CG running (CIM)'      -Value $running -Level $runningLevel
}

function Write-BaselineProtectionBlocks {
  param([object[]]$Rows)

  $ppl = $Rows | Where-Object { $_.Section -eq 'LSAProtection(PPL)' } | Select-Object -First 1
  Write-UiHeader -Title 'LSA Protection'
  Write-KeyValue -Key 'RunAsPPL' -Value (ConvertTo-DisplayString $ppl.RunAsPPL) -Level (Get-LevelForMatch $ppl.Match_RunAsPPL)

  # Firewall (first 3 profiles)
  Write-UiHeader -Title 'Firewall (first 3 profiles)'
  $firewall = @($Rows | Where-Object { $_.Section -eq 'FirewallProfile' -and $_.Name } | Select-Object -First 3)
  if ($firewall.Count -eq 0) { Write-KeyValue -Key 'Profiles' -Value 'No data' -Level 'Dim' }
  foreach ($p in $firewall) {
    $profileText = "{0}: Enabled={1}, LogAllowed={2}, LogBlocked={3}" -f $p.Name, $p.Enabled, $p.LogAllowed, $p.LogBlocked
    $profileLevel = if ([string]$p.Enabled -eq 'True') { 'Info' } else { 'Bad' }
    Write-KeyValue -Key 'Profile' -Value $profileText -Level $profileLevel
  }
  Write-UiLine ''
}

function Write-BaselineConsole {
  param([object]$Summary, [object[]]$Rows, [object]$RefInfo)

  $refText = 'Defaults (no path provided)'
  if ($RefInfo.Loaded) { $refText = 'Loaded ([configured path])' }
  elseif ($RefInfo.Path) { $refText = 'Defaults (failed: [configured path])' }

  Write-ConsoleSummary -Summary $Summary -Findings (ConvertTo-ArrayList -InputObject $script:Findings.ToArray()) `
    -CustomFields ([ordered]@{
      Rows            = $Summary.Rows
      'Reference JSON' = $refText
    })
  Write-BaselineGuardBlock -Rows $Rows
  Write-BaselineProtectionBlocks -Rows $Rows
}
