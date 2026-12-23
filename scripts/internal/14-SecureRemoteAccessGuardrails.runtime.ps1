#requires -version 5.1
<#
.SYNOPSIS
Runs the secure remote access guardrail capability.
.DESCRIPTION
Evaluates registry, firewall, group, and Remote Assistance policy through an
explicit run state while preserving the public script's output and exit flow.
#>

function New-RemoteAccessRunState {
  param([bool]$Remediate, $CommandContext)
  $script:Findings = Get-FindingsList
  return [pscustomobject]@{
    Start = Get-Date
    IsElevated = Test-IsAdmin
    Remediate = $Remediate
    CommandContext = $CommandContext
    ServerKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
    PolicyKey = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
    Changes = [System.Collections.Generic.List[string]]::new()
    Drifts = [System.Collections.Generic.List[string]]::new()
    Notes = [System.Collections.Generic.List[string]]::new()
    Previous = [System.Collections.Generic.List[object]]::new()
    HadError = $false
    ResultObject = $null
    EventIsBad = $false
    Duration = $null
  }
}

function Get-RemoteAccessProofPath {
  param([string]$ProofPath)
  if (-not [string]::IsNullOrWhiteSpace($ProofPath)) { return $ProofPath }
  return Join-Path ([System.IO.Path]::GetTempPath()) 'SecureRemoteAccessGuardrails-proof.json'
}

function Get-RemoteAccessEventMessage {
  param($RunState,[string]$ProofPath)
  $lines = [System.Collections.Generic.List[string]]::new()
  foreach ($group in @(
      @{ Label='Changed'; Items=$RunState.Changes },
      @{ Label='Drift'; Items=$RunState.Drifts },
      @{ Label='Notes'; Items=$RunState.Notes }
    )) {
    if ($group.Items.Count -gt 0) { [void]$lines.Add("$($group.Label): " + (@($group.Items) -join ' | ')) }
  }
  if ($lines.Count -eq 0) { [void]$lines.Add('Compliant. No drift.') }
  [void]$lines.Add(('Duration: {0:00}:{1:00}:{2:00}' -f $RunState.Duration.Hours,$RunState.Duration.Minutes,$RunState.Duration.Seconds))
  [void]$lines.Add("Proof: $ProofPath")
  return @($lines) -join "`r`n"
}

function Get-RemoteAccessPresentation {
  param($RunState,[bool]$Remediate,[bool]$Strict)
  $statusColor = 'Green'; $statusText = 'COMPLIANT'
  if ($RunState.EventIsBad) { $statusColor = 'Yellow'; $statusText = 'ATTENTION' }
  if ($RunState.HadError) { $statusColor = 'Red'; $statusText = 'ERROR' }
  return [pscustomobject]@{
    StatusColor=$statusColor; StatusText=$statusText
    ElevatedColor=(Select-RemoteAccessColor $RunState.IsElevated Green Yellow)
    RemediateColor=(Select-RemoteAccessColor $Remediate Yellow Gray)
    StrictColor=(Select-RemoteAccessColor $Strict Yellow Gray)
    EventColor=(Select-RemoteAccessColor $RunState.EventIsBad Yellow Green)
    ChangesColor=(Select-RemoteAccessColor ($RunState.Changes.Count -gt 0) Yellow Gray)
    DriftsColor=(Select-RemoteAccessColor ($RunState.Drifts.Count -gt 0) Yellow Green)
    NotesColor=(Select-RemoteAccessColor ($RunState.Notes.Count -gt 0) Cyan Gray)
  }
}

function Select-RemoteAccessColor {
  param([bool]$Condition,[string]$WhenTrue,[string]$WhenFalse)
  if ($Condition) { return $WhenTrue }
  return $WhenFalse
}

function Write-RemoteAccessSummary {
  param($RunState, [string]$ProofPath, [bool]$Remediate, [bool]$Strict)
  $presentation = Get-RemoteAccessPresentation $RunState $Remediate $Strict
  Write-UiLine ''
  Write-UiSeparator -Title 'Secure Remote Access Guardrails'
  Write-KeyValue -Key Computer -Value $env:COMPUTERNAME -Color Gray
  Write-KeyValue -Key Elevated -Value $RunState.IsElevated.ToString() -Color $presentation.ElevatedColor
  Write-KeyValue -Key Remediate -Value $Remediate -Color $presentation.RemediateColor
  Write-KeyValue -Key Strict -Value $Strict -Color $presentation.StrictColor
  Write-KeyValue -Key EventId -Value $RunState.ResultObject.EventId -Color $presentation.EventColor
  Write-KeyValue -Key Proof -Value $ProofPath -Color Cyan
  Write-KeyValue -Key Duration -Value ('{0:00}:{1:00}:{2:00}' -f $RunState.Duration.Hours,$RunState.Duration.Minutes,$RunState.Duration.Seconds) -Color Gray
  Write-UiSeparator
  Write-UiLine -Text "Status: $($presentation.StatusText)" -Color $presentation.StatusColor
  Write-KeyValue -Key Changes -Value $RunState.Changes.Count -Color $presentation.ChangesColor
  Write-KeyValue -Key Drifts -Value $RunState.Drifts.Count -Color $presentation.DriftsColor
  Write-KeyValue -Key Notes -Value $RunState.Notes.Count -Color $presentation.NotesColor
  Write-UiLine ''
  Write-UiList -Header Changes -Items @($RunState.Changes) -Color Yellow
  Write-UiList -Header Drift -Items @($RunState.Drifts) -Color Yellow
  Write-UiList -Header Notes -Items @($RunState.Notes) -Color Cyan
  Write-Information -MessageData ("Guardrails done. EventId={0}, Proof={1}" -f $RunState.ResultObject.EventId,$ProofPath) -InformationAction Continue
}

function New-RemoteAccessResultObject {
  param([Parameter(Mandatory)]$RunState, [Parameter(Mandatory)]$Options)
  return [pscustomobject]@{
    TimestampUtc = (Get-Date).ToUniversalTime().ToString('o')
    ComputerName = $env:COMPUTERNAME
    User = $env:USERNAME
    Elevated = $RunState.IsElevated
    Remediate = $Options.Remediate
    Strict = $Options.Strict
    CatalogPath = $(if ($Options.CatalogPath) { '[configured path]' } else { $null })
    ConfigPath = $(if ($Options.ConfigPath) { '[configured path]' } else { $null })
    ProofPath = $Options.ProofPath
    Changed = @($RunState.Changes)
    Previous = @($RunState.Previous)
    Drift = @($RunState.Drifts)
    Notes = @($RunState.Notes)
    EventId = $(if ($RunState.EventIsBad) { 4850 } else { 4840 })
    HasError = $RunState.HadError
    HasDrift = ($RunState.Drifts.Count -gt 0)
  }
}

function Invoke-RemoteAccessPolicy {
  param([Parameter(Mandatory)]$RunState, [Parameter(Mandatory)]$Options)
  if (-not $RunState.IsElevated) { $RunState.Notes.Add('Not elevated: some settings cannot be read or changed.') }
  try {
    $catalog = Get-RemoteAccessCatalog -CatalogPath $Options.CatalogPath -ConfigPath $Options.ConfigPath
    $null = Ensure-EventSource -Source $Options.EventSource -LogName $Options.EventLog -Mode $Mode -WhatIf:$WhatIfPreference
    if ($null -eq $catalog.RDP) { $RunState.Notes.Add('The catalog has no RDP section; RDP was not checked.') } else {
      Add-RdpPolicyConflicts -RunState $RunState -Rdp $catalog.RDP
      Update-RdpRegistryHardening -RunState $RunState -Rdp $catalog.RDP
      Update-RdpAccess -RunState $RunState -Rdp $catalog.RDP
      Update-RdpGroupMembership -RunState $RunState -Rdp $catalog.RDP
    }
    if ($null -eq $catalog.RemoteAssistance) { $RunState.Notes.Add('The catalog has no RemoteAssistance section; Remote Assistance was not checked.') }
    else { Update-RemoteAssistance -RunState $RunState -Assistance $catalog.RemoteAssistance }
  } catch {
    $null = Add-RemoteAccessFinding -RunState $RunState -Code 'RDP-RunFailed' -Severity High -Message "The run stopped: $($_.Exception.Message)"
    $RunState.HadError = $true
  }
}

function Complete-RemoteAccessRun {
  # Proof file, event, and console. A proof that cannot be written is a failure of the run.
  param([Parameter(Mandatory)]$RunState, [Parameter(Mandatory)]$Options)

  $RunState.Duration = New-TimeSpan -Start $RunState.Start -End (Get-Date)
  $open = Get-OpenFindingResultToken -Findings $script:Findings.ToArray()
  $RunState.EventIsBad = $RunState.HadError -or ($Options.Strict -and $open -ne 'OK')
  $RunState.ResultObject = New-RemoteAccessResultObject -RunState $RunState -Options $Options
  try { Save-Json -InputObject $RunState.ResultObject -Path $Options.ProofPath -Depth 6 } catch {
    $null = Add-RemoteAccessFinding -RunState $RunState -Code 'RDP-ProofFailed' -Severity High -Message "The proof file could not be written: $($_.Exception.Message)"
    $RunState.HadError = $true
    $RunState.EventIsBad = $true
    $RunState.ResultObject = New-RemoteAccessResultObject -RunState $RunState -Options $Options
  }
  Write-HealthEvent -Id $RunState.ResultObject.EventId -Message (Get-RemoteAccessEventMessage $RunState $Options.ProofPath) `
    -Level $(if ($RunState.EventIsBad) { 'Warning' } else { 'Information' }) -Source $Options.EventSource -LogName $Options.EventLog
  Write-RemoteAccessSummary $RunState $Options.ProofPath $Options.Remediate $Options.Strict
}
