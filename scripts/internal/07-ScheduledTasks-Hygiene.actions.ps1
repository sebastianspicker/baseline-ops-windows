<#
.SYNOPSIS
Scheduled task hygiene actions helpers.

.DESCRIPTION
Contains capability-private actions behavior for scheduled task inventory and policy evaluation.
#>
function Get-ScheduledTaskEnabledState {
  param($Task)
  $enabledProperty = Get-PropValue -Object $Task -Name 'Enabled' -Default $null
  if ($null -ne $enabledProperty) { return [bool]$enabledProperty }
  $state = [string](Get-PropValue -Object $Task -Name 'State' -Default '')
  if ($state -eq 'Disabled') { return $false }
  if ($state) { return $true }
  return $null
}

function Get-TaskResultObject {
  param([bool]$Ok, [string]$Status, [string]$Message)
  return [pscustomobject]([ordered]@{ Ok = $Ok; Status = $Status; Message = $Message })
}

function Enable-TaskIfPresent {
  [CmdletBinding(SupportsShouldProcess = $true)]
  param([string]$TaskName,[string]$TaskPath,[switch]$Remediate)
  $TaskPath = Normalize-TaskPath $TaskPath
  $full = "$TaskPath$TaskName"
  try { $t = Get-ScheduledTask -TaskName $TaskName -TaskPath $TaskPath -ErrorAction Stop }
  catch { return (Get-TaskResultObject -Ok $false -Message "$full could not be read: $($_.Exception.Message)") }
  if ((Get-ScheduledTaskEnabledState -Task $t) -ne $false) { return (Get-TaskResultObject -Ok $true) }
  if (-not $Remediate) { return (Get-TaskResultObject -Ok $false -Message "$full disabled") }
  if (-not $PSCmdlet.ShouldProcess($full,"Enable-ScheduledTask")) { return (Get-TaskResultObject -Ok $false -Status Skipped -Message "$full disabled") }
  try {
    Enable-ScheduledTask -TaskName $TaskName -TaskPath $TaskPath -ErrorAction Stop | Out-Null
    $after = Get-ScheduledTask -TaskName $TaskName -TaskPath $TaskPath -ErrorAction Stop
    if ((Get-ScheduledTaskEnabledState -Task $after) -ne $true) { throw 'the task is still disabled' }
    return (Get-TaskResultObject -Ok $true -Status Done -Message "Enabled $full")
  } catch {
    return (Get-TaskResultObject -Ok $false -Status Failed -Message "Enable failed for ${full}: $($_.Exception.Message)")
  }
}

function Save-QuarantineTaskXml {
  param([string]$TaskName,[string]$TaskPath,[string]$QuarantineDir,[string]$Full,$CommandContext,$Actions)
  try {
    $xmlObj = Export-TaskXmlObject -TaskName $TaskName -TaskPath $TaskPath
    if (-not $xmlObj) { $Actions.Add("Export failed for $Full (no XML)"); return 'Failed' }
    $name = $Full.TrimStart('\') -replace '[\\/:*?"<>|]','_'
    if ($name.Length -gt 120) { $name = $name.Substring(0, 120) }
    # The hash keeps \A\B_C and \A_B\C apart, the time keeps earlier copies.
    $safeName = '{0}-{1}-{2}.xml' -f $name, (Get-TextSha256 -Text $Full.ToLowerInvariant()).Substring(0, 12), (Get-Date).ToString('yyyyMMddHHmmssfff')
    $outPath  = Join-Path $QuarantineDir $safeName
    if (-not $CommandContext.ShouldProcess($outPath,"Write quarantine XML")) { return 'Declined' }
    [void](Initialize-ProtectedDirectory -Path $QuarantineDir -Base ([Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData)))
    $stream = [System.IO.File]::Open($outPath, [System.IO.FileMode]::CreateNew)
    try {
      $bytes = (New-Object System.Text.UTF8Encoding($false)).GetBytes($xmlObj.OuterXml)
      $stream.Write($bytes, 0, $bytes.Length)
    } finally { $stream.Dispose() }
    $Actions.Add("Exported $Full -> $outPath")
    return 'Exported'
  } catch {
    $Actions.Add("Export failed for ${TaskPath}${TaskName}: $($_.Exception.Message)")
    return 'Failed'
  }
}

function Get-QuarantineResultObject {
  param([string]$Status, $Actions, [string]$ErrorText)
  return [pscustomobject]([ordered]@{ Ok = ($Status -ne 'Failed'); Status = $Status; Actions = @($Actions); Error = $ErrorText })
}

function Quarantine-Task {
  [CmdletBinding(SupportsShouldProcess = $true)]
  param([string]$TaskName,[string]$TaskPath,[string]$QuarantineDir,[switch]$Remediate)
  $TaskPath = Normalize-TaskPath $TaskPath
  $full = "$TaskPath$TaskName"
  if (-not $Remediate) {
    return [pscustomobject]([ordered]@{ Ok=$false; Status=$null; Actions=@(); Error="Remediation off" })
  }
  $act = New-Object System.Collections.Generic.List[string]
  $export = Save-QuarantineTaskXml $TaskName $TaskPath $QuarantineDir $full $PSCmdlet $act
  if ($export -eq 'Failed') {
    $act.Add("Disable skipped: no backup for $full")
    return (Get-QuarantineResultObject -Status Failed -Actions $act -ErrorText ($act -join '; '))
  }
  if ($export -ne 'Exported' -or -not $PSCmdlet.ShouldProcess($full,"Disable-ScheduledTask")) {
    $act.Add("Skipped quarantine of $full (WhatIf or declined)")
    return (Get-QuarantineResultObject -Status Skipped -Actions $act)
  }
  try {
    Disable-ScheduledTask -TaskName $TaskName -TaskPath $TaskPath -ErrorAction Stop | Out-Null
    $after = Get-ScheduledTask -TaskName $TaskName -TaskPath $TaskPath -ErrorAction Stop
    if ((Get-ScheduledTaskEnabledState -Task $after) -ne $false) { throw 'the task is still enabled' }
    $act.Add("Disabled $full")
    return (Get-QuarantineResultObject -Status Done -Actions $act)
  } catch {
    $act.Add("Disable failed for ${full}: $($_.Exception.Message)")
    return (Get-QuarantineResultObject -Status Failed -Actions $act -ErrorText ($act[$act.Count - 1]))
  }
}
