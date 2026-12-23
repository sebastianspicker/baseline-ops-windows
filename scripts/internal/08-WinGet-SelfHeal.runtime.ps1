<#
.SYNOPSIS
Coordinates WinGet self-heal checks and result production.

.DESCRIPTION
Maintains explicit capability state across configuration, WinGet, redistributable,
private-source, source-update, event, and presentation phases.
#>

function New-WinGetSelfHealState {
  param([hashtable]$Inputs)
  return @{
    Inputs = $Inputs
    Records = New-Object System.Collections.Generic.List[object]
    ConfigLoaded = $false
    VcX64Path = $Inputs.InstallerX64Path
    VcX86Path = $Inputs.InstallerX86Path
    VcArgs = '/install /quiet /norestart'
    PrivateName = $Inputs.PrivateSourceName
    PrivateUrl = $Inputs.PrivateSourceUrl
    PrivateType = 'Microsoft.Rest'
    WingetPath = $null
    WingetVersionRaw = $null
    SupportsSourceAgreement = $false
    OverallOk = $false
    ResultToken = 'FAIL'
    Failed = $false
    AddDeclined = $false
  }
}

function New-WinGetSelfHealInputs {
  param($BoundParameters, $DecisionContext, [bool]$Remediate)
  return @{
    ConfigPath = $ConfigPath
    InstallerX64Path = $InstallerX64Path
    InstallerX86Path = $InstallerX86Path
    PrivateSourceName = $PrivateSourceName
    PrivateSourceUrl = $PrivateSourceUrl
    RequirePrivateSource = $RequirePrivateSource
    DiagnoseWingetErrors = [bool]$DiagnoseWingetErrors
    FailOnSourceUpdateError = [bool]$FailOnSourceUpdateError
    Remediate = $Remediate
    Strict = [bool]$Strict
    BoundParameters = $BoundParameters
    DecisionContext = $DecisionContext
  }
}

function Initialize-WinGetSelfHealEventSource {
  $null = Ensure-EventSource -Source 'WinGet-SelfHeal' -LogName Application -Mode $Mode -WhatIf:$WhatIfPreference
}

function Initialize-WinGetSelfHealConfiguration {
  param([hashtable]$RunState)
  $config = Read-RequiredJsonFile -Path $RunState.Inputs.ConfigPath
  if ($config) {
    $RunState.ConfigLoaded = $true
    $RunState.PrivateName = Get-WinGetConfiguredPrivateSourceName -RunState $RunState -Config $config
  }
  $status = if ($RunState.ConfigLoaded) { 'OK' } else { 'Skipped' }
  $message = if ($RunState.ConfigLoaded) { 'Loaded (path redacted).' } else { 'No configuration file given. Using defaults/parameters.' }
  Add-Record -List $RunState.Records -Record (Get-CheckRecord -Name Config -Status $status -Message $message -Data @{
    ConfigPath = if ($RunState.Inputs.ConfigPath) { '[configured path]' } else { '[not configured]' }
    RequirePrivateSource = $RunState.Inputs.RequirePrivateSource
  })
}

function Get-WinGetConfiguredPrivateSourceName {
  param([hashtable]$RunState, $Config)
  if ($RunState.Inputs.Remediate -or $RunState.PrivateName) { return $RunState.PrivateName }
  $configuredName = Get-NestedPropValue -Object $Config -Path @('Winget', 'PrivateSourceName')
  if ($null -eq $configuredName) { return $RunState.PrivateName }
  if ($configuredName -isnot [string]) { throw 'Configuration file cannot be used: Winget.PrivateSourceName must be a string.' }
  return $configuredName
}

function Add-WinGetVersionRecord {
  param([hashtable]$RunState, $VersionResult, $Version)
  if ($VersionResult.ExitCode -ne 0 -or -not $Version) {
    Add-Record -List $RunState.Records -Record (Get-CheckRecord -Name WinGet -Status Error -Message 'Version check failed.' -Data @{
      ExitCode = $VersionResult.ExitCode
      StdErr = $VersionResult.StdErr.Trim()
      StdOut = $VersionResult.StdOut.Trim()
    })
    return
  }
  if (-not (Is-Version-AtLeast -v $Version -maj 1 -min 6 -pat 0)) {
    Add-Record -List $RunState.Records -Record (Get-CheckRecord -Name WinGet -Status Error -Message 'Version too old.' -Data @{
      Have = $Version.Raw
      Need = '1.6.0'
    })
    return
  }
  Add-Record -List $RunState.Records -Record (Get-CheckRecord -Name WinGet -Status OK -Message 'OK.' -Data @{
    Version = $Version.Raw
    Path = $RunState.WingetPath
  })
}

function Test-WinGetSelfHealExecutable {
  param([hashtable]$RunState)
  $RunState.WingetPath = Resolve-TrustedWingetPath
  if (-not $RunState.WingetPath) {
    Add-Record -List $RunState.Records -Record (Get-CheckRecord -Name WinGet -Status Error -Message 'winget.exe not found.')
    return
  }
  $env:WINGET_SUPPRESS_PROMPT = '1'
  $versionResult = Invoke-Winget -WingetPath $RunState.WingetPath -WingetArgs @('--version')
  $version = Parse-Version $versionResult.StdOut
  $RunState.WingetVersionRaw = $versionResult.StdOut.Trim()
  Add-WinGetVersionRecord -RunState $RunState -VersionResult $versionResult -Version $version
  # Only the source refresh of Remediate needs this probe.
  if (-not $RunState.Inputs.Remediate) { return }
  $RunState.SupportsSourceAgreement = Test-WingetSupportsAcceptSourceAgreements -WingetPath $RunState.WingetPath
  Add-Record -List $RunState.Records -Record (Get-CheckRecord -Name WinGetSourceUpdateCapabilities -Status OK `
    -Message 'Capability probe done.' -Data @{ AcceptSourceAgreementsForSourceUpdate = $RunState.SupportsSourceAgreement })
}

function Add-VcRedistRemediationRecord {
  param([hashtable]$RunState, [string]$Architecture, [string]$InstallerPath)
  $installed, $detail = Install-VcRedist -Path $InstallerPath -InstallArgs $RunState.VcArgs -Architecture $Architecture
  $status = 'Error'
  $message = 'Install failed.'
  if ($detail -eq 'Skipped by ShouldProcess') { $status = 'Skipped'; $message = $detail }
  elseif ($installed) { $status, $message = Confirm-VcRedistInstallation -RunState $RunState -Architecture $Architecture -Detail $detail }
  if ($status -eq 'Error') { $RunState.Failed = $true }
  Add-Record -List $RunState.Records -Record (Get-CheckRecord -Name "VcRedist$($Architecture.ToUpper())Remediation" `
    -Status $status -Message $message -Data @{ Detail = $detail; InstallerPath = $InstallerPath })
}

function Confirm-VcRedistInstallation {
  param([hashtable]$RunState, [string]$Architecture, [string]$Detail)
  $present, $version = Test-VcRedistInstalled -Arch $Architecture
  if ($present) {
    # The check after the installation replaces the earlier "missing" record.
    $name = "VcRedist$($Architecture.ToUpper())"
    foreach ($old in @($RunState.Records.ToArray() | Where-Object Name -eq $name)) { [void]$RunState.Records.Remove($old) }
    Add-Record -List $RunState.Records -Record (Get-CheckRecord -Name $name -Status OK -Message 'OK.' -Data @{ Version = $version })
  }
  if ($Detail -eq 'RestartRequired') { return 'Warning', 'Installed; a restart is required.' }
  if ($present) { return 'OK', 'Installed.' }
  return 'Error', 'The installer ended without error, but the package is not detected.'
}

function Test-WinGetVcRedistX64 {
  param([hashtable]$RunState)
  $installed, $version = Test-VcRedistInstalled -Arch x64
  if ($installed) {
    Add-Record -List $RunState.Records -Record (Get-CheckRecord -Name VcRedistX64 -Status OK -Message 'OK.' -Data @{ Version = $version })
    return
  }
  Add-Record -List $RunState.Records -Record (Get-CheckRecord -Name VcRedistX64 -Status Error -Message 'Missing.')
  if (-not $RunState.Inputs.Remediate) { return }
  if (-not $RunState.VcX64Path) {
    Add-Record -List $RunState.Records -Record (Get-CheckRecord -Name VcRedistX64Remediation -Status Error `
      -Message 'Remediation requested but installer path not configured.')
    $RunState.Failed = $true
    return
  }
  Add-VcRedistRemediationRecord -RunState $RunState -Architecture x64 -InstallerPath $RunState.VcX64Path
}

function Test-WinGetVcRedistX86 {
  param([hashtable]$RunState)
  $installed, $version = Test-VcRedistInstalled -Arch x86
  if ($installed) {
    Add-Record -List $RunState.Records -Record (Get-CheckRecord -Name VcRedistX86 -Status OK -Message 'OK.' -Data @{ Version = $version })
    return
  }
  Add-Record -List $RunState.Records -Record (Get-CheckRecord -Name VcRedistX86 -Status Warning -Message 'Not installed (optional).')
  if ($RunState.Inputs.Remediate -and $RunState.VcX86Path) {
    Add-VcRedistRemediationRecord -RunState $RunState -Architecture x86 -InstallerPath $RunState.VcX86Path
  }
}

function Test-WinGetPrivateSource {
  param([hashtable]$RunState)
  if (-not $RunState.Inputs.RequirePrivateSource) {
    Add-Record -List $RunState.Records -Record (Get-CheckRecord -Name PrivateSource -Status Skipped -Message 'Not required.')
    return
  }
  if (-not $RunState.WingetPath) {
    Add-Record -List $RunState.Records -Record (Get-CheckRecord -Name PrivateSource -Status Error -Message 'Skipped (winget missing).')
    return
  }
  $authorized = (Test-WinGetAddRequested -RunState $RunState) -and
    $RunState.Inputs.DecisionContext.ShouldProcess("WinGet source '$($RunState.PrivateName)'", 'Add the source if it is missing')
  $present, $message = Ensure-PrivateSource -WingetPath $RunState.WingetPath -Name $RunState.PrivateName `
    -Url $RunState.PrivateUrl -Type $RunState.PrivateType -DoIt:$authorized
  Add-WinGetPrivateSourceRecord -RunState $RunState -Present ([bool]$present) -Message $message -Authorized ([bool]$authorized)
}

function Add-WinGetPrivateSourceRecord {
  param([hashtable]$RunState, [bool]$Present, [string]$Message, [bool]$Authorized)
  $status = if ($Present) { 'OK' } else { 'Error' }
  if (-not $Present -and $Authorized) { $RunState.Failed = $true }
  # A declined or simulated addition is not an error of the run, but the source is still missing.
  if (-not $Present -and -not $Authorized -and (Test-WinGetAddRequested -RunState $RunState)) {
    $status = 'Skipped'
    $RunState.AddDeclined = $true
  }
  Add-Record -List $RunState.Records -Record (Get-CheckRecord -Name PrivateSource -Status $status -Message $Message `
    -Data (Get-PrivateSourceResultMetadata -Name $RunState.PrivateName -Type $RunState.PrivateType))
}

function Test-WinGetAddRequested {
  param([hashtable]$RunState)
  return ($RunState.Inputs.Remediate -and
    $RunState.Inputs.BoundParameters.ContainsKey('PrivateSourceName') -and
    $RunState.Inputs.BoundParameters.ContainsKey('PrivateSourceUrl'))
}

function Add-WinGetSourceUpdateFailure {
  param([hashtable]$RunState, $UpdateResult)
  $diagnostic = $null
  if ($RunState.Inputs.DiagnoseWingetErrors) {
    $diagnostic = Get-WingetErrorText -WingetPath $RunState.WingetPath -ExitCode $UpdateResult.ExitCode
  }
  $status = if ($RunState.Inputs.FailOnSourceUpdateError) { 'Error' } else { 'Warning' }
  if ($status -eq 'Error') { $RunState.Failed = $true }
  Add-Record -List $RunState.Records -Record (Get-CheckRecord -Name SourceUpdate -Status $status -Message 'Failed.' -Data @{
    ExitCode = $UpdateResult.ExitCode
    ExitCodeHex = Convert-ExitCodeToHex32 -ExitCode $UpdateResult.ExitCode
    StdErr = $UpdateResult.StdErr.Trim()
    StdOut = $UpdateResult.StdOut.Trim()
    WingetError = $diagnostic
    Args = ($UpdateResult.Args -join ' ')
  })
}

function Update-WinGetSources {
  param([hashtable]$RunState)
  if (-not $RunState.WingetPath) {
    Add-Record -List $RunState.Records -Record (Get-CheckRecord -Name SourceUpdate -Status Skipped -Message 'Skipped (winget missing).')
    return
  }
  if (-not $RunState.Inputs.Remediate) {
    Add-Record -List $RunState.Records -Record (Get-CheckRecord -Name SourceUpdate -Status Skipped -Message 'Skipped (audit mode).')
    return
  }
  if (-not $RunState.Inputs.DecisionContext.ShouldProcess('WinGet sources', 'Refresh source metadata')) {
    Add-Record -List $RunState.Records -Record (Get-CheckRecord -Name SourceUpdate -Status Skipped -Message 'Skipped by ShouldProcess.')
    return
  }
  $update = Invoke-WingetSourceUpdate -WingetPath $RunState.WingetPath `
    -SupportAcceptSourceAgreements:$RunState.SupportsSourceAgreement
  if ($update.ExitCode -eq 0) {
    Add-Record -List $RunState.Records -Record (Get-CheckRecord -Name SourceUpdate -Status OK -Message 'OK.')
  }
  else {
    Add-WinGetSourceUpdateFailure -RunState $RunState -UpdateResult $update
  }
}

function Write-WinGetSelfHealEvent {
  param([hashtable]$RunState)
  $eventLines = foreach ($record in $RunState.Records) {
    '[{0}] {1}: {2}' -f $record.Status, $record.Name, (Get-TextOrEmpty $record.Message)
  }
  $eventId = if ($RunState.OverallOk) { 4100 } else { 4110 }
  $eventLevel = if ($RunState.OverallOk) { 'Information' } else { 'Warning' }
  Write-HealthEvent -Id $eventId -Msg ($eventLines -join "`r`n") -Level $eventLevel `
    -Source 'WinGet-SelfHeal' -LogName Application
}

function Write-WinGetSelfHealRecords {
  param([hashtable]$RunState)
  if ($script:NoConsole) { return }
  Write-UiLine ''
  Write-UiLine 'Checks:' -ForegroundColor Cyan
  foreach ($record in $RunState.Records) {
    $color = Get-StatusColor -Status $record.Status
    Write-UiLine ("- {0,-32} {1,-8} {2}" -f $record.Name, $record.Status, (Get-TextOrEmpty $record.Message)) `
      -ForegroundColor $color
  }
}

function Write-WinGetSelfHealSummary {
  param([hashtable]$RunState)
  $display = Get-WinGetSelfHealDisplayValues -RunState $RunState
  Write-ConsoleHeader -Title 'WinGet Self-Heal Summary'
  Write-KeyValue -Key Status -Value $display.StatusText -ValueColor $display.StatusColor
  Write-KeyValue -Key Remediate -Value $display.RemediateText -ValueColor $display.RemediateColor
  Write-KeyValue -Key RequirePrivateSource -Value ([string]$RunState.Inputs.RequirePrivateSource) `
    -ValueColor $display.PrivateSourceColor
  Write-KeyValue -Key ConfigPath -Value $display.ConfigPath -ValueColor Gray
  if ($RunState.WingetVersionRaw) {
    Write-KeyValue -Key WinGetVersion -Value $RunState.WingetVersionRaw -ValueColor White
  }
  Write-WinGetSelfHealRecords -RunState $RunState
}

function Get-WinGetSelfHealDisplayValues {
  param([hashtable]$RunState)
  return @{
    StatusText = if ($RunState.OverallOk) { 'OK' } else { 'NOT OK' }
    StatusColor = if ($RunState.OverallOk) { 'Green' } else { 'Red' }
    RemediateText = if ($RunState.Inputs.Remediate) { 'Yes' } else { 'No' }
    RemediateColor = if ($RunState.Inputs.Remediate) { 'Yellow' } else { 'Gray' }
    PrivateSourceColor = if ($RunState.Inputs.RequirePrivateSource) { 'Yellow' } else { 'Gray' }
    ConfigPath = if ($RunState.Inputs.ConfigPath) { '[configured path]' } else { '[not configured]' }
  }
}

function Add-WinGetSelfHealFindings {
  param([hashtable]$RunState)
  foreach ($record in @($RunState.Records.ToArray() | Where-Object Status -in 'Error', 'Warning')) {
    $severity = if ($record.Status -eq 'Error') { 'High' } else { 'Medium' }
    Add-Finding -FindingList $script:Findings -Code "WinGet-$($record.Name)" -Severity $severity -Message "$($record.Name): $($record.Message)"
  }
  if ($RunState.AddDeclined) {
    Add-Finding -FindingList $script:Findings -Code 'WinGet-PrivateSourceMissing' -Severity 'High' -Message 'The private source is missing and was not added.'
  }
}

function Complete-WinGetSelfHeal {
  param([hashtable]$RunState)
  if ($RunState.Records.Count -eq 0) {
    Add-Record -List $RunState.Records -Record (Get-CheckRecord -Name Runtime -Status Error `
      -Message 'No records were produced (early termination).')
    $RunState.Failed = $true
  }
  Add-WinGetSelfHealFindings -RunState $RunState
  $RunState.OverallOk = (Get-OverallOk -Records $RunState.Records.ToArray()) -and -not $RunState.AddDeclined
  Write-WinGetSelfHealEvent -RunState $RunState
  Write-WinGetSelfHealSummary -RunState $RunState
  $RunState.ResultToken = Get-OpenFindingResultToken -Findings $script:Findings.ToArray() -Strict:$RunState.Inputs.Strict -Failed:$RunState.Failed
}

function Invoke-WinGetSelfHeal {
  param([hashtable]$RunState)
  try {
    Initialize-WinGetSelfHealConfiguration -RunState $RunState
    # Registering the source is a change, so it waits until the input is known to be usable.
    Initialize-WinGetSelfHealEventSource
    Test-WinGetSelfHealExecutable -RunState $RunState
    Test-WinGetVcRedistX64 -RunState $RunState
    Test-WinGetVcRedistX86 -RunState $RunState
    Test-WinGetPrivateSource -RunState $RunState
    Update-WinGetSources -RunState $RunState
  }
  catch {
    $RunState.Failed = $true
    Add-Record -List $RunState.Records -Record (Get-CheckRecord -Name UnhandledException -Status Error `
      -Message $_.Exception.Message -Data @{ Position = Get-TextOrEmpty $_.InvocationInfo.PositionMessage })
  }
  finally {
    Complete-WinGetSelfHeal -RunState $RunState
  }
}
