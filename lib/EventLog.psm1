<#
.SYNOPSIS
Windows Event Log helpers for health scripts.

.DESCRIPTION
Provides functions to ensure an event source exists and to write structured
health events to the Windows Application Event Log.
#>

Set-StrictMode -Version Latest

<#
.SYNOPSIS
  Tests whether a Windows Event Log source is registered.
.DESCRIPTION
  Isolates the platform source lookup used before event writing.
#>
function Test-EventLogSourceExists {
  [CmdletBinding()]
  param([Parameter(Mandatory)][string]$Source)

  return [System.Diagnostics.EventLog]::SourceExists($Source)
}

<#
.SYNOPSIS
  Registers a Windows Event Log source.
.DESCRIPTION
  Creates the source for the requested event log when it is absent.
#>
function Register-EventLogSource {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)][string]$Source,
    [Parameter(Mandatory)][string]$LogName
  )

  $sourceData = [System.Diagnostics.EventSourceCreationData]::new($Source, $LogName)
  [System.Diagnostics.EventLog]::CreateEventSource($sourceData)
}

<#
.SYNOPSIS
  Writes one structured Windows Event Log entry.
.DESCRIPTION
  Creates and disposes the event-log writer around a single record.
#>
function Write-EventLogEntry {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)][string]$LogName,
    [Parameter(Mandatory)][string]$Source,
    [Parameter(Mandatory)][int]$Id,
    [Parameter(Mandatory)][string]$Message,
    [Parameter(Mandatory)][ValidateSet('Information','Warning','Error')][string]$Level
  )

  $entryType = [System.Diagnostics.EventLogEntryType]$Level
  $eventLog = [System.Diagnostics.EventLog]::new($LogName, '.', $Source)
  try {
    $eventLog.WriteEntry($Message, $entryType, $Id)
  } finally {
    $eventLog.Dispose()
  }
}

<#
.SYNOPSIS
Ensures a Windows Event Log source is registered.
.DESCRIPTION
Returns whether the source can be used. A missing source is a machine-wide registry change, so it is
registered only in Remediate mode and only when ShouldProcess approves it. Audit never registers one.
.PARAMETER Source
Event source name (alias: SourceName).
.PARAMETER LogName
Event log name (default: Application).
.PARAMETER Mode
Mode of the calling capability.
#>
function Ensure-EventSource {
  [CmdletBinding(SupportsShouldProcess = $true)]
  [OutputType([bool])]
  param(
    [Parameter(Mandatory)][Alias('SourceName')][string]$Source,
    [Alias('Log')][string]$LogName = 'Application',
    [Parameter(Mandatory)][ValidateSet('Audit','Remediate')][string]$Mode
  )

  try {
    if (Test-EventLogSourceExists -Source $Source) { return $true }
    if ($Mode -ne 'Remediate') {
      Write-Verbose "Event source '$Source' is not registered. Audit does not register it, so no health event is written."
      return $false
    }
    if (-not $PSCmdlet.ShouldProcess($Source, "Register event source in the $LogName log")) { return $false }
    Register-EventLogSource -Source $Source -LogName $LogName
    return $true
  } catch {
    Write-Warning "Event source '$Source' is not available, so no health event is written: $($_.Exception.Message)"
    return $false
  }
}

<#
.SYNOPSIS
Writes a health event to the Windows Event Log.
.DESCRIPTION
Writes nothing to the success stream unless PassThru is set, so that a capability emits only its result.
Skips the entry when the source is not registered: WriteEntry would otherwise register it by itself.
.PARAMETER Id
Event ID for the log entry.
.PARAMETER Message
Event message text.
.PARAMETER Level
Entry type: Information, Warning, or Error.
.PARAMETER Source
Registered event source name.
.PARAMETER LogName
Event log name (default: Application).
.PARAMETER PassThru
Returns whether the entry was written.
#>
function Write-HealthEvent {
  [CmdletBinding()]
  [OutputType([bool])]
  param(
    [Parameter(Mandatory)][int]$Id,
    [Parameter(Mandatory)][Alias('Msg')][string]$Message,
    [ValidateSet('Information','Warning','Error')][string]$Level = 'Information',
    [Parameter(Mandatory)][string]$Source,
    [Alias('Log')][string]$LogName = 'Application',
    [switch]$PassThru
  )

  $written = $false
  try {
    if (Test-EventLogSourceExists -Source $Source) {
      Write-EventLogEntry -LogName $LogName -Source $Source -Id $Id -Message $Message -Level $Level
      $written = $true
    } else {
      Write-Verbose "Health event $Id was not written: event source '$Source' is not registered."
    }
  } catch {
    Write-Warning "Health event $Id was not written: $($_.Exception.Message)"
  }
  if ($PassThru) { return $written }
}

Export-ModuleMember -Function Ensure-EventSource,Write-HealthEvent
