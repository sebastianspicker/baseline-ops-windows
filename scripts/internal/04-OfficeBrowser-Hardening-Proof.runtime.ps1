#requires -version 5.1
<#
.SYNOPSIS
  Provides private Office and browser hardening phases.
.DESCRIPTION
  Preserves capability-local policy, confirmation, error, and proof semantics for the public entry point.
#>

function Add-OfficeBrowserError {
  param($RunState, [string]$Message)
  $RunState.failed = $true
  $RunState.overallOk = $false
  $RunState.globalNotes.Add($Message) | Out-Null
  Add-Finding -FindingList $script:Findings -Code 'OB-Error' -Severity 'High' -Message $Message
}

function Initialize-OfficeBrowserProofRun {
  param($RunState)
  $RunState.isAdmin = Test-IsAdmin
  $RunState.globalNotes = New-Object System.Collections.Generic.List[string]
  $RunState.proofPath = $RunState.DefaultProofPath
  $RunState.overallOk = $true
  $RunState.failed = $false
  $RunState.allItems = New-Object System.Collections.Generic.List[object]
  $RunState.catalogInfo = [pscustomobject]@{ Catalog = $null; LoadedFrom = 'None'; Notes = @() }

  if (-not $RunState.isAdmin) {
    $RunState.globalNotes.Add("Not elevated: HKLM (Edge) and Program Files (Firefox) writes may fail.") | Out-Null
  }

  try {
    $RunState.catalogInfo = Load-Catalog -CatalogPath $RunState.CatalogPath -ConfigPath $RunState.ConfigPath -DefaultCatalogJson $RunState.DefaultCatalogJson
  }
  catch {
    Add-OfficeBrowserError -RunState $RunState -Message "Nothing was checked or changed: $($_.Exception.Message)"
    return
  }
  foreach ($n in $RunState.catalogInfo.Notes) {
    $RunState.globalNotes.Add($n) | Out-Null
  }
  $RunState.cat = $RunState.catalogInfo.Catalog
  $null = Ensure-EventSource -Source $RunState.EventSource -Log $RunState.EventLog -Mode $Mode -WhatIf:$WhatIfPreference

  $proofOverride = Get-TextOrNull $RunState.cat.Proof.OutFile
  $RunState.proofPath = Resolve-OperatorControlledOutputPath -DefaultPath $RunState.DefaultProofPath `
    -ConfiguredPath $proofOverride -SettingName 'Proof.OutFile' -InputKind catalog

}

function Complete-OfficeBrowserProof {
  param($RunState)
  $RunState.allSafe = @($RunState.allItems | ForEach-Object { Ensure-ProofItemLike $_ })

  $RunState.nonCompliant = @($RunState.allSafe | Where-Object { (Bool-Prop $_ 'Compliant' $true) -eq $false })
  if ($RunState.nonCompliant.Count -gt 0) {
    $RunState.overallOk = $false
  }

  if (@($RunState.nonCompliant | Where-Object { $_.Message -match '^(Write failed|Set attempted)' }).Count -gt 0) {
    $RunState.failed = $true
  }

  $RunState.changedCount = @($RunState.allSafe | Where-Object { (Bool-Prop $_ 'Changed' $false) -eq $true }).Count

  $RunState.proof = [ordered]@{
    Time = (Get-Date).ToString("s")
    Hostname = $env:COMPUTERNAME
    Strict = [bool]$RunState.Strict
    Remediate = [bool]$RunState.Remediate
    IsAdmin = [bool]$RunState.isAdmin
    Catalog = [ordered]@{ LoadedFrom = $RunState.catalogInfo.LoadedFrom }
    Notes = @($RunState.globalNotes)
    Summary = [ordered]@{
      TotalItems = $RunState.allSafe.Count
      NonCompliant = $RunState.nonCompliant.Count
      Changed = $RunState.changedCount
    }
    Items = @($RunState.allSafe)
  }

}

function Save-OfficeBrowserProof {
  param($RunState)
  try {
    Save-Json -InputObject $RunState.proof -Path $RunState.proofPath -NoBom
  }
  catch {
    Add-OfficeBrowserError -RunState $RunState -Message "Failed to write proof JSON: $($_.Exception.Message)"
  }

}

function Write-OfficeBrowserHealthEvent {
  param($RunState)
  try {
    $eventId = 4940
    $level = 'Information'
    if (-not $RunState.overallOk) {
      $eventId = 4950
      $level = 'Warning'
    }

    $msg = @(
      ("Office/Browser hardening: Ok={0} Strict={1} Remediate={2}" -f $RunState.overallOk, [bool]$RunState.Strict, [bool]$RunState.Remediate),
      ("TotalItems={0} NonCompliant={1} Changed={2}" -f $RunState.proof.Summary.TotalItems, $RunState.proof.Summary.NonCompliant, $RunState.proof.Summary.Changed),
      ("Proof JSON: {0}" -f $RunState.proofPath)
    ) -join "`r`n"

    Write-HealthEvent -Id $eventId -Msg $msg -Level $level -Source $RunState.EventSource -Log $RunState.EventLog
  }
  catch {
    Write-Verbose ("Office/browser health event write failed: {0}" -f $_.Exception.Message)
  }

}

function Add-OfficeBrowserFindings {
  param($RunState)
  foreach ($nc in @($RunState.nonCompliant)) {
    $prod = Get-OptionalProperty -Object $nc -Name 'Product' -Default 'Unknown'
    $area = Get-OptionalProperty -Object $nc -Name 'Area' -Default ''
    $name = Get-OptionalProperty -Object $nc -Name 'Name' -Default ''
    $msg = Get-OptionalProperty -Object $nc -Name 'Message' -Default ("{0}/{1}/{2} not compliant" -f $prod, $area, $name)
    $code = "OB-{0}" -f ($prod -replace '\s', '')
    Add-Finding -FindingList $script:Findings -Code $code -Severity 'Medium' -Message $msg `
      -Extra @{ Product = $prod
      Area = $area
      Name = $name
    }
  }
  # A Group Policy that sets a replaced value restores it, so the old value is shown.
  foreach ($item in @($RunState.allSafe | Where-Object { $_.Changed -and $_.Message -match '\(was |old file kept' })) {
    Add-Finding -FindingList $script:Findings -Code 'OB-ValueReplaced' -Severity 'Info' -Message "$($item.Target) $($item.Name): $($item.Message)"
  }

}

function Invoke-OfficeBrowserHardeners {
  param($RunState)
  try {
    foreach ($i in (Ensure-Office  -OfficeCfg  $RunState.cat.Office  -Remediate:$RunState.Remediate)) {
      $RunState.allItems.Add($i) | Out-Null
    }
    foreach ($i in (Ensure-Edge    -EdgeCfg    $RunState.cat.Edge    -Remediate:$RunState.Remediate)) {
      $RunState.allItems.Add($i) | Out-Null
    }
    foreach ($i in (Ensure-Firefox -FirefoxCfg $RunState.cat.Firefox -Remediate:$RunState.Remediate -DecisionContext $RunState.DecisionContext)) {
      $RunState.allItems.Add($i) | Out-Null
    }
  }
  catch {
    Add-OfficeBrowserError -RunState $RunState -Message "Unhandled error during evaluation: $($_.Exception.Message)"
  }
}

function Invoke-OfficeBrowserProof {
  param($RunState)
  Initialize-OfficeBrowserProofRun -RunState $RunState
  if ($RunState.cat) {
    Invoke-OfficeBrowserHardeners -RunState $RunState
  }

  Complete-OfficeBrowserProof -RunState $RunState

  Save-OfficeBrowserProof -RunState $RunState

  Write-OfficeBrowserHealthEvent -RunState $RunState

  Write-ConsoleSummary -AllItems @($RunState.allSafe) -CatalogInfo $RunState.catalogInfo -ProofPath $RunState.proofPath -IsAdmin $RunState.isAdmin -Remediate ([bool]$RunState.Remediate) -Strict ([bool]$RunState.Strict) -Notes @($RunState.globalNotes)

  Add-OfficeBrowserFindings -RunState $RunState
}

function New-OfficeBrowserRunState {
  param([hashtable]$Inputs)
  $state = @{
    EventSource = $null
    EventLog = $null
    DefaultProofPath = $null
    DefaultCatalogJson = $null
    isAdmin = $null
    globalNotes = $null
    proofPath = $null
    overallOk = $null
    catalogInfo = $null
    cat = $null
    failed = $null
    DecisionContext = $null
    allItems = $null
    allSafe = $null
    nonCompliant = $null
    changedCount = $null
    proof = $null
    CatalogPath = $null
    ConfigPath = $null
    Remediate = $null
    Strict = $null
  }
  foreach ($key in $Inputs.Keys) {
    $state[$key] = $Inputs[$key]
  }
  $state.EventSource = 'OfficeBrowser-Hardening'
  $state.EventLog = 'Application'
  $state.DefaultProofPath = Join-Path ([System.IO.Path]::GetTempPath()) 'OfficeBrowser-Hardening-Proof.json'
  $state.DefaultCatalogJson = Get-DefaultOfficeBrowserCatalog
  return $state
}
