<#
.SYNOPSIS
Private configuration, export, console and run handling for the App Control audit.

.DESCRIPTION
Reads the optional configuration, runs the capability 43 audit and presents its result.
#>

function Get-AppControlConfigDefaults {
  return @{
    Enabled               = $true
    IncludeEfiScan        = $true
    IncludeXmlFiles       = $true
    IncludeP7bFiles       = $true
    IncludeCipFiles       = $true
    ExportDelimiter       = ','
    PreferWriteInformation= $false  # if true: summary uses Write-Information additionally
  }
}

function ConvertTo-AppControlConfigValue {
  param([string]$Name, [object]$Value)

  if ($Name -eq 'ExportDelimiter') {
    if ($Value -is [string] -and $Value.Length -eq 1) { return $Value }
  } else {
    $flag = ConvertTo-BooleanOrNull $Value
    if ($null -ne $flag) { return $flag }
  }
  throw "Config JSON cannot be used: $Name has an invalid value."
}

function Read-AppControlConfig {
  # Without a path the defaults apply; a path that cannot be used throws.
  param([string]$Path)

  $config = Get-AppControlConfigDefaults
  $data = Read-RequiredJsonFile -Path $Path -Label 'Config JSON'
  if ($null -eq $data) {
    Add-Finding -FindingList $script:Findings -Code 'AC-ConfigMissing' -Severity 'Info' -Message 'No config JSON provided; using defaults.'
    return $config
  }
  foreach ($key in @($config.Keys)) {
    $property = $data.PSObject.Properties[$key]
    if ($null -ne $property) { $config[$key] = ConvertTo-AppControlConfigValue -Name $key -Value $property.Value }
  }
  if (@(Get-OptionalProperty -Object $data -Name 'AdditionalPolicyRoots' | Where-Object { $_ }).Count -gt 0) {
    Add-Finding -FindingList $script:Findings -Code 'AC-ConfigPolicyRootsIgnored' -Severity 'Medium' `
      -Message 'AdditionalPolicyRoots in the config file is ignored; only the fixed local policy folders are scanned.'
  }
  return $config
}

function Get-AppControlSkippedAudit {
  # Stands in for the audit when the config disables it or cannot be used.
  $indicators = [pscustomobject]@{
    CodeIntegrityLogName = 'Microsoft-Windows-CodeIntegrity/Operational'
    LookbackHours        = $HoursBack
    RunningAsAdmin       = Test-IsAdmin
    CILogEnabled         = $null
    RecentCIEventsCount  = 0
    PolicyFilesCount     = 0
    LikelyActive         = $null
    ScannedRootsCount    = 0
  }
  [pscustomobject]@{ Indicators = $indicators; PolicyFiles = @(); Events = @() }
}

function Save-AppControlCsv {
  param([AllowEmptyCollection()][object[]]$InputObject, [string]$Path, [string]$Delimiter)

  Save-Csv -InputObject $InputObject -Path $Path
  # Save-Csv writes commas; rewrite the sanitized rows only for another configured delimiter.
  if ($InputObject.Count -gt 0 -and $Delimiter -ne ',') {
    # Read completely before writing the same file.
    @(Import-Csv -LiteralPath $Path) |
      Export-Csv -LiteralPath $Path -NoTypeInformation -Encoding UTF8 -Delimiter $Delimiter -WhatIf:$false -Confirm:$false
  }
}

function Export-AppControlReport {
  param([object]$Summary, [object]$Audit, [string]$Delimiter)

  try {
    $folder = Split-Path -Path $ExportPath -Parent
    if (-not $folder) { $folder = (Get-Location).Path }
    $base = Join-Path $folder ([IO.Path]::GetFileNameWithoutExtension($ExportPath))
    $tables = [ordered]@{
      summary          = @($Summary)
      indicators       = @($Audit.Indicators)
      findings         = @($script:Findings.ToArray())
      policyfiles      = @($Audit.PolicyFiles)
      recent_ci_events = @($Audit.Events | Select-Object -First $ExportEventsTop)
    }
    foreach ($name in $tables.Keys) {
      Save-AppControlCsv -InputObject @($tables[$name]) -Path ("{0}_{1}.csv" -f $base, $name) -Delimiter $Delimiter
    }
  } catch {
    Add-Finding -FindingList $script:Findings -Code 'AC-ExportFailed' -Severity 'Medium' -Message ("CSV export failed: {0}" -f $_.Exception.Message)
  }
}

function Write-AppControlConsole {
  param([object]$Summary, [object]$Audit, [bool]$UseInformation)

  Write-ConsoleSummary -Summary $Summary -Findings (ConvertTo-ArrayList -InputObject $script:Findings.ToArray()) `
    -CustomFields ([ordered]@{
      RunningAsAdmin   = $Audit.Indicators.RunningAsAdmin
      'CI Log Enabled' = $Audit.Indicators.CILogEnabled
      'CI Events'      = $Audit.Indicators.RecentCIEventsCount
      'Policies Found' = $Audit.Indicators.PolicyFilesCount
      LikelyActive     = $Summary.LikelyActive
    })
  Write-AppControlDetails -Audit $Audit
  if ($UseInformation) {
    Write-Information ("AppControl audit complete. LikelyActive={0}" -f $Summary.LikelyActive) -InformationAction Continue
  }
}

function Write-AppControlDetails {
  param([object]$Audit)

  if (@($Audit.PolicyFiles).Count -gt 0) {
    Write-UiLine ''
    Write-UiLine 'Policy files by kind:' -ForegroundColor Cyan
    $Audit.PolicyFiles | Group-Object KindHint | Sort-Object Name | ForEach-Object {
      Write-UiLine ("- {0}: {1}" -f $_.Name, $_.Count)
    }
  }
  $latestEvent = @($Audit.Events) | Select-Object -First 1
  if ($latestEvent) {
    Write-UiLine ''
    Write-UiLine ("Latest CI event    : {0} (Id {1}, {2})" -f $latestEvent.TimeCreated, $latestEvent.Id, $latestEvent.LevelDisplayName)
  }
}

function Get-AppControlRunConfig {
  try {
    return [pscustomobject]@{ Config = (Read-AppControlConfig -Path $ConfigPath); Failed = $false }
  } catch {
    Add-Finding -FindingList $script:Findings -Code 'AC-ConfigInvalid' -Severity 'High' -Message $_.Exception.Message
    return [pscustomobject]@{ Config = (Get-AppControlConfigDefaults); Failed = $true }
  }
}

function Invoke-Capability43Main {
  $loaded = Get-AppControlRunConfig
  $config = $loaded.Config
  $failed = $loaded.Failed

  if (-not $failed -and -not $config.Enabled) {
    Add-Finding -FindingList $script:Findings -Code 'AC-DisabledByConfig' -Severity 'Low' -Message 'Audit disabled by config; nothing was checked.'
  }
  $audit = if ($failed -or -not $config.Enabled) { Get-AppControlSkippedAudit } else { Invoke-Capability43Audit -Config $config }

  $summary = [pscustomobject]@{
    ComputerName  = $env:COMPUTERNAME
    LikelyActive  = $audit.Indicators.LikelyActive
    FindingsCount = $script:Findings.Count
    Timestamp     = Get-Date
  }
  if ($ExportPath) { Export-AppControlReport -Summary $summary -Audit $audit -Delimiter $config.ExportDelimiter }
  $summary.FindingsCount = $script:Findings.Count
  if (-not $Quiet) { Write-AppControlConsole -Summary $summary -Audit $audit -UseInformation $config.PreferWriteInformation }
  [pscustomobject]@{ Summary = $summary; Audit = $audit; Failed = $failed }
}
