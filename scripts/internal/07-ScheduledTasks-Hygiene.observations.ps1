<#
.SYNOPSIS
Scheduled task hygiene observations helpers.

.DESCRIPTION
Contains capability-private observations behavior for scheduled task inventory and policy evaluation.
#>
function Export-TaskXmlObject {
  param([string]$TaskName,[string]$TaskPath)
  $TaskPath = Normalize-TaskPath $TaskPath
  try {
    # Export-ScheduledTask returns an XML string.
    $xml = Export-ScheduledTask -TaskName $TaskName -TaskPath $TaskPath -ErrorAction Stop
    return [xml]$xml
  } catch { return $null }
}

function ConvertFrom-TaskExecAction {
  param($Action)
  $command = Resolve-TaskCommandPath ([string](Get-PropValue $Action 'Command' $null))
  $arguments = [string](Get-PropValue $Action 'Arguments' $null)
  $workingDirectory = Expand-NormalizePath ([string](Get-PropValue $Action 'WorkingDirectory' $null))
  return [pscustomobject]([ordered]@{
    Command = $command
    Arguments = $arguments
    WorkingDirectory = $workingDirectory
    CommandLine = ((@($command, $arguments) -join ' ').Trim())
    ActionType = 'Exec'
  })
}

function Get-TaskXmlChild {
  # Under strict mode a missing or empty element cannot be read as a property.
  param($Node, [string]$Name)
  if ($null -eq $Node) { return $null }
  return ($Node.ChildNodes | Where-Object { $_.LocalName -eq $Name } | Select-Object -First 1)
}

function Get-TaskXmlText {
  param($Node, [string]$Name)
  $child = Get-TaskXmlChild -Node $Node -Name $Name
  if ($child) { return $child.InnerText }
  return $null
}

function Get-TaskActionsFromXml {
  param($ActionsNode)
  if ($null -eq $ActionsNode) { return @() }
  foreach ($node in @($ActionsNode.ChildNodes | Where-Object { $_.NodeType -eq 'Element' })) {
    if ($node.LocalName -eq 'Exec') { ConvertFrom-TaskExecAction -Action $node }
    else { [pscustomobject]([ordered]@{ Command = $null; Arguments = $null; WorkingDirectory = $null; CommandLine = $null; ActionType = $node.LocalName }) }
  }
}

function Get-TaskTriggerNames {
  param($Root)
  $triggers = Get-TaskXmlChild -Node $Root -Name 'Triggers'
  if ($null -eq $triggers) { return @() }
  return @($triggers.ChildNodes | ForEach-Object { $_.LocalName })
}

function Get-TaskMetaFromXml {
  param($Root)
  $principal = Get-TaskXmlChild -Node (Get-TaskXmlChild -Node $Root -Name 'Principals') -Name 'Principal'
  return [pscustomobject]([ordered]@{
    Author = Get-TaskXmlText -Node (Get-TaskXmlChild -Node $Root -Name 'RegistrationInfo') -Name 'Author'
    PrincipalUser = Get-TaskXmlText -Node $principal -Name 'UserId'
    RunLevel = Get-TaskXmlText -Node $principal -Name 'RunLevel'
    Hidden = (Get-TaskXmlText -Node (Get-TaskXmlChild -Node $Root -Name 'Settings') -Name 'Hidden') -eq 'true'
    Triggers = @(Get-TaskTriggerNames -Root $Root)
  })
}

function Get-ValidTaskRunTime {
  param($TaskInfo, [string]$Property)
  try {
    $value = $TaskInfo.$Property
    if ($value -and $value -gt (Get-Date '2000-01-01')) { return $value }
  }
  catch { return $null }
  return $null
}

function Get-TaskStateEnabled {
  param([string]$State)
  if ($state -eq 'Disabled') { $enabled = $false }
  elseif ($state -in @('Ready','Running','Queued')) { $enabled = $true }
  else { $enabled = $null }
  return $enabled
}

function Get-TaskStateInfo {
  # The state is a property of the task; the run information has none.
  param([string]$TaskName,[string]$TaskPath,[string]$State)
  $TaskPath = Normalize-TaskPath $TaskPath
  try { $taskInfo = Get-ScheduledTaskInfo -TaskName $TaskName -TaskPath $TaskPath -ErrorAction Stop } catch { $taskInfo = $null }
  $state = if ($State) { $State } else { 'Unknown' }
  $lastResult = try { if ($taskInfo) { $taskInfo.LastTaskResult } else { $null } } catch { $null }
  return [pscustomobject]([ordered]@{
    State          = $state
    Enabled        = Get-TaskStateEnabled -State $state
    NextRunTime    = if ($taskInfo) { Get-ValidTaskRunTime -TaskInfo $taskInfo -Property NextRunTime } else { $null }
    LastRunTime    = if ($taskInfo) { Get-ValidTaskRunTime -TaskInfo $taskInfo -Property LastRunTime } else { $null }
    LastTaskResult = $lastResult
  })
}

function Get-TaskInfo {
  param($Task)
  $taskName = [string](Get-PropValue -Object $Task -Name 'TaskName' -Default $null)
  $taskPath = Normalize-TaskPath ([string](Get-PropValue -Object $Task -Name 'TaskPath' -Default "\"))
  if ([string]::IsNullOrWhiteSpace($taskName)) {
    return [pscustomobject]([ordered]@{
      Name           = $null
      TaskPath       = $taskPath
      FullPath       = $null
      Enabled        = $null
      State          = "Unknown"
      NextRunTime    = $null
      LastRunTime    = $null
      LastTaskResult = $null
      Author         = $null
      PrincipalUser  = $null
      RunLevel       = $null
      Hidden         = $false
      Triggers       = @()
      Actions        = @()
      Unreadable     = $true
    })
  }
  $xml     = Export-TaskXmlObject -TaskName $taskName -TaskPath $taskPath
  $root    = if ($xml) { $xml.DocumentElement } else { $null }
  $actionsNode = Get-TaskXmlChild -Node $root -Name 'Actions'
  $actions = @(Get-TaskActionsFromXml -ActionsNode $actionsNode)
  $meta    = Get-TaskMetaFromXml -Root $root
  $si      = Get-TaskStateInfo -TaskName $taskName -TaskPath $taskPath -State ([string](Get-PropValue -Object $Task -Name 'State' -Default ''))
  return [pscustomobject]([ordered]@{
    Name           = $taskName
    TaskPath       = $taskPath
    FullPath       = Normalize-FullTaskPath -TaskPath $taskPath -TaskName $taskName
    Enabled        = $si.Enabled
    State          = $si.State
    NextRunTime    = $si.NextRunTime
    LastRunTime    = $si.LastRunTime
    LastTaskResult = $si.LastTaskResult
    Author         = $meta.Author
    PrincipalUser  = $meta.PrincipalUser
    RunLevel       = $meta.RunLevel
    Hidden         = $meta.Hidden
    Triggers       = @($meta.Triggers)
    Actions        = $actions
    Unreadable     = ($null -eq $actionsNode)
  })
}

function Get-PublisherInfo {
  param([string]$FilePath)
  if (-not $FilePath -or -not (Test-Path -LiteralPath $FilePath)) {
    return [pscustomobject]([ordered]@{ Subject=$null; IsSigned=$false; IsValid=$false; Status=$null })
  }
  try {
    $sig = Get-AuthenticodeSignature -LiteralPath $FilePath -ErrorAction Stop
    $subject = $null
    try { $subject = $sig.SignerCertificate.Subject } catch { $subject = $null }
    return [pscustomobject]([ordered]@{
      Subject  = $subject
      IsSigned = [bool]$sig.SignerCertificate
      IsValid  = ($sig.Status -eq 'Valid')
      Status   = [string]$sig.Status
    })
  } catch {
    return [pscustomobject]([ordered]@{ Subject=$null; IsSigned=$false; IsValid=$false; Status="Error" })
  }
}

function New-TaskRiskRecord {
  return [pscustomobject]([ordered]@{
    IsCritical       = $false
    IsAllowed        = $false
    Risky            = $false
    Reasons          = @()
    ActionPath       = $null
    CommandLine      = $null
    WorkingDirectory = $null
    PublisherSubject = $null
    PublisherValid   = $null
    SignatureStatus  = $null
  })
}

function Set-TaskRiskActionMetadata {
  param($Risk, $Action)
  $Risk.ActionPath = $action.Command
  $Risk.CommandLine = $action.CommandLine
  $Risk.WorkingDirectory = $action.WorkingDirectory
  if (-not $Risk.ActionPath) { return }
  $publisher = Get-PublisherInfo -FilePath $Risk.ActionPath
  $Risk.PublisherSubject = $publisher.Subject
  $Risk.PublisherValid = $publisher.IsValid
  $Risk.SignatureStatus = $publisher.Status
}

function Add-TaskActionPathRisks {
  param($Risk, [object]$Catalog, [bool]$Enabled)
  if (-not $Enabled -or -not $Risk.ActionPath) { return }
  $denyPaths = Get-PropValue $Catalog 'DenyActionPathRegex' @()
  if (Match-AnyRegex $Risk.ActionPath $denyPaths) {
    $Risk.Risky = $true; $Risk.Reasons += 'ActionPath in denied location'
  }
  if ($Risk.WorkingDirectory -and (Match-AnyRegex $Risk.WorkingDirectory $denyPaths)) {
    $Risk.Risky = $true; $Risk.Reasons += 'WorkingDirectory in denied location'
  }
  if (-not (StartsWithAny $Risk.ActionPath (Get-PropValue $Catalog 'AllowActionPathPrefixes' @()))) {
    $Risk.Risky = $true; $Risk.Reasons += 'ActionPath not under allowed prefixes'
  }
}

function Test-TaskPublisherApproved {
  param($Risk, [object]$Catalog)
  foreach ($regex in @(Get-PropValue $Catalog 'AllowPublisherOrgRegex' @())) {
    if ($Risk.PublisherSubject -and $regex.IsMatch($Risk.PublisherSubject)) { return $true }
  }
  return $false
}

function Add-TaskPrivilegeRisk {
  param($Risk, $TaskInfo, [object]$Catalog)
  # RunLevel belongs to the task, the path and signature to one action.
  if ($TaskInfo.RunLevel -notmatch 'Highest' -or -not $Risk.ActionPath) { return }
  if (-not $Risk.PublisherValid) {
    $Risk.Risky = $true; $Risk.Reasons += 'HighestPrivileges with non-valid signature'
  }
  elseif (-not (Test-TaskPublisherApproved -Risk $Risk -Catalog $Catalog)) {
    $Risk.Risky = $true; $Risk.Reasons += 'HighestPrivileges with unapproved publisher'
  }
}

function Get-TaskEffectiveEnabled {
  param($TaskInfo)
  if ($null -ne $TaskInfo.Enabled) { return [bool]$TaskInfo.Enabled }
  return [bool]($TaskInfo.State -and $TaskInfo.State -ne 'Disabled')
}

function Add-HiddenTaskRisk {
  param($Risk, $TaskInfo)
  if ($TaskInfo.Hidden -and (@($TaskInfo.Triggers) -contains 'LogonTrigger')) {
    $Risk.Risky = $true
    $Risk.Reasons += 'Hidden + LogonTrigger'
  }
}

function Get-TaskActionRisk {
  param($Action, $TaskInfo, [object]$Catalog, [bool]$Enabled)
  $risk = New-TaskRiskRecord
  Set-TaskRiskActionMetadata -Risk $risk -Action $Action
  Add-TaskActionPathRisks -Risk $risk -Catalog $Catalog -Enabled $Enabled
  if ($Enabled -and $risk.CommandLine -and (Match-AnyRegex $risk.CommandLine (Get-PropValue $Catalog 'DenyCommandLineRegex' @()))) {
    $risk.Risky = $true; $risk.Reasons += 'CommandLine matches denied patterns'
  }
  Add-TaskPrivilegeRisk -Risk $risk -TaskInfo $TaskInfo -Catalog $Catalog
  return $risk
}

function Evaluate-TaskRisk {
  # Every program action counts; the record shows the first risky one.
  param([pscustomobject]$TaskInfo,[object]$Catalog,[switch]$AsEnabled)
  $enabled = $AsEnabled -or (Get-TaskEffectiveEnabled -TaskInfo $TaskInfo)
  $assessed = @(foreach ($action in @($TaskInfo.Actions)) {
      if ([string](Get-PropValue $action 'ActionType' 'Exec') -eq 'Exec') { Get-TaskActionRisk -Action $action -TaskInfo $TaskInfo -Catalog $Catalog -Enabled $enabled }
    })
  $risky = @($assessed | Where-Object { $_.Risky })
  $risk = @($risky + $assessed + (New-TaskRiskRecord)) | Select-Object -First 1
  $risk.Reasons = @($risky | ForEach-Object { $_.Reasons } | Select-Object -Unique)
  $full = [string]$TaskInfo.FullPath
  if (Match-AnyRegex $full (Get-PropValue $Catalog 'CriticalTasks' @()))  { $risk.IsCritical = $true }
  if (Match-AnyRegex $full (Get-PropValue $Catalog 'AllowTaskExact' @())) { $risk.IsAllowed  = $true }
  Add-HiddenTaskRisk -Risk $risk -TaskInfo $TaskInfo
  return $risk
}
