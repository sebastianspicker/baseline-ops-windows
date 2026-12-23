<#
.SYNOPSIS
Settings, enrollment pulse, events and certificates of the auto-enrollment health check.

.DESCRIPTION
A configuration file that was given but cannot be used throws. A query that fails is reported as a finding
and is never read as "no events" or "no certificates".
#>

function Get-CertConfig {
  param([AllowNull()][AllowEmptyString()][string]$Path)

  $values = @{}
  $config = Read-RequiredJsonFile -Path $Path
  if ($null -ne $config) {
    foreach ($property in $config.PSObject.Properties) { Set-CertConfigValue -Values $values -Name $property.Name -Value $property.Value }
  }
  return [pscustomobject]@{ Loaded = ($null -ne $config); Values = $values }
}

function Set-CertConfigValue {
  param([hashtable]$Values, [string]$Name, $Value)

  switch ($Name) {
    'WarnDays' { $Values[$Name] = ConvertTo-ConfigNumber -Name $Name -Value $Value -Maximum 3650 }
    'HoursBack' { $Values[$Name] = ConvertTo-ConfigNumber -Name $Name -Value $Value -Maximum 168 }
    { $_ -in 'RequirePrivateKey','IncludeExpired' } { $Values[$Name] = ConvertTo-CertConfigSwitch -Name $Name -Value $Value }
    { $_ -in 'LogName','ExportPath' } {
      if ($Value -isnot [string]) { throw "Configuration file cannot be used: $Name must be text." }
      if (-not [string]::IsNullOrWhiteSpace($Value)) { $Values[$Name] = $Value }
    }
  }
}

function ConvertTo-CertConfigSwitch {
  param([string]$Name, $Value)

  if ($Value -is [bool]) { return $Value }
  $text = ([string]$Value).Trim()
  if ($text -match '^(?i:1|true|yes|y)$') { return $true }
  if ($text -match '^(?i:0|false|no|n)$') { return $false }
  throw "Configuration file cannot be used: $Name must be true or false."
}

function Invoke-CertificateEnrollmentPulse {
  [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
  param([hashtable]$RunState)

  if ($RunState.NoPulse) { $RunState.autoEnrollError = 'Skipped (NoPulse).'; return }
  if ($RunState.Mode -ne 'Remediate') {
    if ($RunState.PulseRequested) {
      Add-Finding -FindingList $script:Findings -Code 'CERT-PulseNotRun' -Severity 'Low' -Message 'certutil -pulse can request and renew certificates, so it runs only with -Mode Remediate.'
    }
    return
  }
  if (-not $PSCmdlet.ShouldProcess($env:COMPUTERNAME, 'Run certutil -pulse, which can request and renew certificates')) {
    Add-Finding -FindingList $script:Findings -Code 'CERT-PulseNotRun' -Severity 'Low' -Message 'The auto-enrollment pulse was not run.'
    return
  }
  try {
    $pulse = Invoke-NativeCommand -Command 'certutil.exe' -Arguments @('-pulse') -CaptureOutput -Quiet -TimeoutSeconds 120 -MaxOutputBytes 262144
    if (Test-CertutilPulseFailed -Result $pulse) { throw 'certutil -pulse timed out, failed, or produced truncated output.' }
    $RunState.autoEnrollTriggered = $true
  } catch {
    $RunState.autoEnrollError = $_.Exception.Message
    $RunState.failed = $true
    Add-Finding -FindingList $script:Findings -Code 'CERT-PulseFailed' -Severity 'Medium' -Message ("AutoEnrollment pulse failed: {0}" -f $_.Exception.Message)
  }
}

function Test-CertutilPulseFailed {
  param($Result)
  return [bool]((($null -eq $Result) -or (-not $Result.Success)) -or $Result.TimedOut -or $Result.OutputTruncated -or $Result.StderrTruncated)
}

function Get-CertEventQuery {
  param([Parameter(Mandatory)][hashtable]$Filter)

  try {
    return [pscustomobject]@{ Events = @(Get-WinEvent -FilterHashtable $Filter -ErrorAction Stop); Failure = $null; ErrorId = '' }
  } catch {
    # An empty log raises an error too; only the ID tells it apart, the text is localized.
    $source = (@($Filter['LogName'], $Filter['ProviderName']) | Where-Object { $_ }) -join '/'
    $failure = if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { $null } else { "$($source): $($_.Exception.Message)" }
    return [pscustomobject]@{ Events = @(); Failure = $failure; ErrorId = [string]$_.FullyQualifiedErrorId }
  }
}

function Get-CertApplicationEvents {
  param([Parameter(Mandatory)][DateTime]$StartTime)

  $events = @()
  $failures = @()
  $answered = 0
  foreach ($provider in 'Microsoft-Windows-CertificateServicesClient-AutoEnrollment', 'Microsoft-Windows-CertificateServicesClient-CertEnroll', 'Microsoft-Windows-CertificateServicesClient') {
    $query = Get-CertEventQuery -Filter @{ LogName = 'Application'; ProviderName = $provider; StartTime = $StartTime }
    # A provider that is not registered has written nothing.
    if ($query.Failure -and $query.ErrorId -notlike 'NoProvidersFound*') { $failures += $query.Failure; continue }
    $answered++
    $events += @($query.Events)
  }
  return [pscustomobject]@{ Events = $events; Failures = $failures; Answered = $answered }
}

# Enrollment errors reach the Application log even when the operational log answers, so both are read.
function Get-AutoEnrollEvents {
  param(
    [Parameter(Mandatory)][DateTime]$StartTime,
    [Parameter(Mandatory)][string]$OperationalLogName,
    [string]$DefaultLogName
  )

  $operational = Get-CertEventQuery -Filter @{ LogName = $OperationalLogName; StartTime = $StartTime }
  $application = Get-CertApplicationEvents -StartTime $StartTime
  # Not every Windows has the default operational log; a log that was named explicitly must exist.
  $absent = $OperationalLogName -eq $DefaultLogName -and $operational.ErrorId -like 'NoMatchingLogsFound*'
  $reported = if (-not $absent) { $operational.Failure }
  $failures = @(@($reported) + @($application.Failures) | Where-Object { $_ })

  $mode = 'None'
  if ($application.Answered -gt 0) { $mode = 'ApplicationFallback' }
  if (-not $operational.Failure) { $mode = 'Operational' }
  return [pscustomobject]@{
    Mode                 = $mode
    LogNameUsed          = @{ Operational = $OperationalLogName; ApplicationFallback = 'Application' }[$mode]
    OperationalAvailable = (-not $operational.Failure)
    Error                = $(if ($failures.Count -gt 0) { $failures -join ' | ' } else { $operational.Failure })
    Failed               = ($failures.Count -gt 0 -or $mode -eq 'None')
    Events               = @($operational.Events) + @($application.Events)
  }
}

function Add-CertEventFinding {
  param([Parameter(Mandatory)]$EventQuery)

  if ($EventQuery.Failed) {
    Add-Finding -FindingList $script:Findings -Code 'CERT-EventQueryFailed' -Severity 'Medium' `
      -Message ("Auto-enrollment events could not be checked: {0}" -f $EventQuery.Error)
  }
  # 1 is Critical, 2 is Error; the level names are localized.
  $errors = @($EventQuery.Events | Where-Object { $_.Level -in 1, 2 })
  if ($errors.Count -gt 0) {
    $ids = @($errors | ForEach-Object { $_.Id } | Sort-Object -Unique) -join ', '
    Add-Finding -FindingList $script:Findings -Code 'CERT-EnrollmentErrors' -Severity 'Medium' `
      -Message ("Certificate enrollment logged {0} error event(s), IDs: {1}." -f $errors.Count, $ids)
  }
}

function Get-ExpiringMachineCertificate {
  param([int]$WarnDays, [bool]$IncludeExpired, [bool]$RequirePrivateKey)

  $now = Get-Date
  $deadline = $now.AddDays($WarnDays)
  Get-ChildItem -Path 'Cert:\LocalMachine\My' -ErrorAction Stop |
    Where-Object { -not $RequirePrivateKey -or $_.HasPrivateKey } |
    Where-Object { $_.NotAfter -le $deadline -and ($IncludeExpired -or $_.NotAfter -ge $now) } |
    Select-Object Subject, Thumbprint, NotAfter, Issuer, FriendlyName, HasPrivateKey
}

function Add-CertExpiryFinding {
  param([AllowEmptyCollection()][object[]]$Certificates)

  foreach ($cert in $Certificates) {
    $daysLeft = [math]::Round(($cert.NotAfter - (Get-Date)).TotalDays, 0)
    $expired = $cert.NotAfter -lt (Get-Date)
    $code = if ($expired) { 'CERT-Expired' } else { 'CERT-Expiring' }
    $text = if ($expired) { 'Certificate expired on {0:yyyy-MM-dd}' -f $cert.NotAfter } else { "Certificate expiring in $daysLeft days" }
    $severity = if ($daysLeft -le 7) { 'High' } elseif ($daysLeft -le 14) { 'Medium' } else { 'Low' }
    Add-Finding -FindingList $script:Findings -Code $code -Severity $severity `
      -Message ("{0}: {1} (Thumbprint: {2})" -f $text, $cert.Subject, $cert.Thumbprint) `
      -Extra @{ Subject = $cert.Subject; Thumbprint = $cert.Thumbprint; NotAfter = $cert.NotAfter; DaysLeft = $daysLeft }
  }
}
