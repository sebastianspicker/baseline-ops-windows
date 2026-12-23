#requires -version 5.1
<#
.SYNOPSIS
  Provides private artifact collection phases.
.DESCRIPTION
  Preserves protected evidence paths, bounded observations, trigger decisions, and artifact proof ordering within this capability.
#>


function Convert-TaskActionsToText {
  param([object[]]$Actions)

  if ($null -eq $Actions -or $Actions.Count -eq 0) {
    return ''
  }

  $parts = New-Object System.Collections.Generic.List[string]

  foreach ($a in $Actions) {
    Add-ArtifactTaskActionText -Parts $parts -Action $a
  }

  return ($parts -join ' | ')
}
function Add-ArtifactTaskActionText {
  param($Parts, $Action)
  $a = $Action
  try {
    $pnames = @($a.PSObject.Properties | ForEach-Object { $_.Name })

    if ($pnames -contains 'Execute') {
      Add-ArtifactExecActionText -Parts $parts -Action $a -PropertyNames $pnames
      return
    }

    if ($pnames -contains 'ClassId') {
      [void]$parts.Add(('[ComHandlerAction] ClassId=' + [string]$a.ClassId))
      return
    }

    [void]$parts.Add(('[Action] ' + $a.GetType().FullName))
  }
  catch {
    [void]$parts.Add('[Action] <unreadable>')
  }

}

function Expand-ArtifactTaskText {
  # Patterns name profile folders, so the usual variables stand for them; the account of this run does not matter.
  param([string]$Text)
  $folders = @{
    APPDATA = 'C:\Users\user\AppData\Roaming'
    LOCALAPPDATA = 'C:\Users\user\AppData\Local'
    TEMP = 'C:\Users\user\AppData\Local\Temp'
    TMP = 'C:\Users\user\AppData\Local\Temp'
    USERPROFILE = 'C:\Users\user'
    PUBLIC = 'C:\Users\Public'
    PROGRAMDATA = 'C:\ProgramData'
    ALLUSERSPROFILE = 'C:\ProgramData'
  }
  foreach ($name in $folders.Keys) {
    $Text = $Text -replace "%$name%", $folders[$name]
  }
  return [Environment]::ExpandEnvironmentVariables($Text)
}
function Test-ArtifactTaskText {
  param([string]$Text, $rx)
  return ((Test-ArtifactRegexMatch -Value $Text -RegexList $rx) -or
    (Test-ArtifactRegexMatch -Value (Expand-ArtifactTaskText -Text $Text) -RegexList $rx))
}
function Test-ArtifactMicrosoftAction {
  # Only a validly signed Microsoft program below ProgramData\Microsoft, with harmless arguments, is exempt.
  param($Action, $rx)
  $execute = ([string](Get-OptionalProperty -Object $Action -Name 'Execute')).Trim().Trim('"')
  $path = [Environment]::ExpandEnvironmentVariables($execute).Replace('/', '\')
  $programData = [Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData)
  $root = $programData.Replace('/', '\').TrimEnd('\') + '\Microsoft\'
  if (-not $path.StartsWith($root, [StringComparison]::OrdinalIgnoreCase) -or $path.Contains('\..\')) {
    return $false
  }
  if (Test-ArtifactTaskText -Text ([string](Get-OptionalProperty -Object $Action -Name 'Arguments')) -rx $rx) {
    return $false
  }
  $signature = Get-FileSignatureInfo ([Environment]::ExpandEnvironmentVariables($execute))
  return ($signature.Signed -and $signature.Publisher -match '(^|, )O=Microsoft Corporation(,|$)')
}
function Test-ArtifactSuspiciousTask {
  param([object[]]$Actions, [string]$ActionText, $rx)
  if (-not (Test-ArtifactTaskText -Text $ActionText -rx $rx)) {
    return $false
  }
  foreach ($action in $Actions) {
    if (-not (Test-ArtifactMicrosoftAction -Action $action -rx $rx)) {
      return $true
    }
  }
  return $false
}

function Export-SuspiciousTaskXml {
  param(
    [string]$outDir,
    [array]$taskRows,
    [int]$MaxXml,
    $res
  )

  [void](Ensure-Directory $outDir)
  $exported = 0

  foreach ($t in ($taskRows | Where-Object { $_.Suspicious -eq $true })) {
    if ($exported -ge $MaxXml) {
      break
    }
    try {
      $safe = (($t.TaskPath + $t.TaskName) -replace '[\\/:*?"<>|]', '_')
      $xmlPath = Join-Path $outDir ($safe + '.xml')
      # S14 fix: validate constructed path does not escape the output directory
      Assert-NoPathTraversal -Path $safe -ParameterName 'TaskName'
      if (-not (Test-PathUnderRoot -Path $xmlPath -Root $outDir)) {
        continue
      }
      for ($copy = 2; Test-Path -LiteralPath $xmlPath; $copy++) {
        $xmlPath = Join-Path $outDir ('{0}_{1}.xml' -f $safe, $copy)
      }
      Export-ScheduledTask -TaskName $t.TaskName -TaskPath $t.TaskPath -ErrorAction Stop | Out-File -FilePath $xmlPath -Encoding UTF8
      $exported++
    }
    catch {
      Add-Error $res ("task XML export failed for '{0}{1}': {2}" -f $t.TaskPath, $t.TaskName, $_.Exception.Message)
    }
  }

  return $exported
}
function Collect-Tasks {
  param([string]$outDir, $cat)

  $res = Get-ResultObject 'Tasks'
  $rx = @()
  try {
    $rx = @($cat.Tasks.__SuspiciousRegex)
  }
  catch {
    Add-Error $res ("task suspicious-regex lookup failed: " + $_.Exception.Message)
  }
  $exportXml = Safe-ToBool $cat.Tasks.ExportXmlForSuspicious $true
  $maxXml = Safe-ToInt  $cat.Tasks.MaxXml 50

  try {
    [void](Ensure-Directory $outDir)

    $tasks = Get-ScheduledTask -ErrorAction Stop
    $flat = foreach ($t in $tasks) {
      Get-ArtifactTaskRow -t $t -rx $rx -res $res
    }

    $flat | Export-Csv -NoTypeInformation -Encoding UTF8 -Path (Join-Path $outDir 'tasks.csv')
    $res.Counts.Total = @($flat).Count
    $res.Counts.Suspicious = @($flat | Where-Object { $_.Suspicious }).Count

    if ($exportXml -and ($res.Counts.Suspicious -gt 0)) {
      $xmlDir = Join-Path $outDir 'xml'
      $exported = Export-SuspiciousTaskXml -outDir $xmlDir -taskRows $flat -MaxXml $maxXml -res $res
      $res.Counts.XmlExported = $exported
    }
    else {
      $res.Counts.XmlExported = 0
    }

    Add-ArtifactTaskFindings -flat $flat
  }
  catch [System.Text.RegularExpressions.RegexMatchTimeoutException] {
    throw
  }
  catch {
    Add-Error $res ("tasks: " + $_.Exception.Message)
    $res.Counts.Total = 0
    $res.Counts.Suspicious = 0
    $res.Counts.XmlExported = 0
  }

  return $res
}
function Get-ArtifactTaskRow {
  param($t, $rx, $res)
  $actions = @()
  try {
    $actions = @($t.Actions)
  }
  catch {
    Add-Unreadable $res ("task actions of $($t.TaskPath)$($t.TaskName): " + $_.Exception.Message)
  }
  $actionText = Convert-TaskActionsToText -Actions $actions

  $isSusp = Test-ArtifactSuspiciousTask -Actions $actions -ActionText $actionText -rx $rx

  [pscustomobject]@{
    TaskName = $t.TaskName
    TaskPath = $t.TaskPath
    State = $t.State
    Author = $t.Author
    Actions = $actionText
    Suspicious = $isSusp
  }

}

function Add-ArtifactTaskFindings {
  param($flat)
  foreach ($t in ($flat | Where-Object { $_.Suspicious })) {
    $extra = @{}
    foreach ($prop in $t.PSObject.Properties) {
      $extra[$prop.Name] = $prop.Value
    }
    [void](Add-Finding -FindingList $script:Findings -Code 'Grabber-SuspiciousTask' -Severity 'Medium' -Message "Suspicious scheduled task detected: $($t.TaskPath)$($t.TaskName)" -Extra $extra)
  }

}

function Test-ArtifactBuiltInWmiEntry {
  # Windows ships one filter, consumer and binding that log service control manager events.
  param($Item, [string]$Class)
  $name = Get-OptionalProperty -Object $Item -Name 'Name'
  if ($Class -eq '__EventFilter') {
    return ($name -eq 'SCM Event Log Filter' -and (Get-OptionalProperty -Object $Item -Name 'Query') -eq 'select * from MSFT_SCMEventLogEvent')
  }
  if ($Class -eq 'NTEventLogEventConsumer') {
    return ($name -eq 'SCM Event Log Consumer')
  }
  if ($Class -ne '__FilterToConsumerBinding') {
    return $false
  }
  return ((Get-ArtifactWmiName -Item $Item -Name 'Filter') -eq 'SCM Event Log Filter' -and
    (Get-ArtifactWmiName -Item $Item -Name 'Consumer') -eq 'SCM Event Log Consumer')
}
function Get-ArtifactWmiName {
  param($Item, [string]$Name)
  return [string](Get-OptionalProperty -Object (Get-OptionalProperty -Object $Item -Name $Name) -Name 'Name')
}
function Export-ArtifactWmiClass {
  param($res, [string]$outDir, [string]$Count, [string]$Class, [string]$File)
  $res.Counts[$Count] = 0
  try {
    $items = @(Get-CimInstance -Namespace root\subscription -ClassName $Class -ErrorAction Stop)
    $items | Export-Csv -NoTypeInformation -Encoding UTF8 -Path (Join-Path $outDir $File)
    $res.Counts[$Count] = $items.Count
    foreach ($item in $items) {
      if (Test-ArtifactBuiltInWmiEntry -Item $item -Class $Class) {
        continue
      }
      $label = Get-OptionalProperty -Object $item -Name 'Name' -Default ('{0} -> {1}' -f (Get-ArtifactWmiName -Item $item -Name 'Filter'), (Get-ArtifactWmiName -Item $item -Name 'Consumer'))
      [void]$res.Entries.Add("$Class $label")
    }
  }
  catch {
    Add-Error $res ("wmi ${Class}: " + $_.Exception.Message)
  }
}
function Collect-WmiPersistence {
  param([string]$outDir)

  $res = Get-ResultObject 'WMI'
  $res | Add-Member -NotePropertyName Entries -NotePropertyValue (New-Object System.Collections.Generic.List[string])
  [void](Ensure-Directory $outDir)
  foreach ($source in @(
      @('Filters', '__EventFilter', 'wmi_eventfilters.csv'),
      @('Bindings', '__FilterToConsumerBinding', 'wmi_bindings.csv'),
      @('Cmd', 'CommandLineEventConsumer', 'wmi_consumers_cmdline.csv'),
      @('ActiveScript', 'ActiveScriptEventConsumer', 'wmi_consumers_activescript.csv'),
      @('NTEventLog', 'NTEventLogEventConsumer', 'wmi_consumers_eventlog.csv'),
      @('LogFile', 'LogFileEventConsumer', 'wmi_consumers_logfile.csv'))) {
    Export-ArtifactWmiClass -res $res -outDir $outDir -Count $source[0] -Class $source[1] -File $source[2]
  }
  return $res
}
function Get-ArtifactRunKeyRows {
  param($res, [string]$Key)
  try {
    if (-not (Test-Path -LiteralPath $Key -ErrorAction Stop)) {
      return
    }
    $p = Get-ItemProperty -Path $Key -ErrorAction Stop
    # A key without values returns nothing.
    if ($null -eq $p) {
      return
    }
    foreach ($prop in $p.PSObject.Properties) {
      if ($prop.Name -in 'PSPath', 'PSParentPath', 'PSChildName', 'PSDrive', 'PSProvider') {
        continue
      }
      [pscustomobject]@{ Key = $Key
        Name = $prop.Name
        Value = [string]$prop.Value
      }
    }
  }
  catch {
    Add-Unreadable $res ("autorun key " + $Key)
  }
}
function Export-Autoruns {
  param([string]$outDir)

  $res = Get-ResultObject 'Autoruns'
  try {
    [void](Ensure-Directory $outDir)

    $targets = @(
      'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run',
      'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
      'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run',
      'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce'
    )

    $rows = foreach ($k in $targets) {
      Get-ArtifactRunKeyRows -res $res -Key $k
    }

    $rows | Export-Csv -NoTypeInformation -Encoding UTF8 -Path (Join-Path $outDir 'autoruns_runkeys.csv')
    $res.Counts.Items = @($rows).Count
  }
  catch {
    Add-Error $res ("autoruns: " + $_.Exception.Message)
    $res.Counts.Items = 0
  }

  return $res
}

function Add-ArtifactExecActionText {
  param($Parts, $Action, $PropertyNames)
  $a = $Action
  $pnames = $PropertyNames
  $exe = [string]$a.Execute
  $arg = $null
  if ($pnames -contains 'Arguments') {
    $arg = [string]$a.Arguments
  }

  if ($exe -and $arg) {
    [void]$parts.Add(($exe + ' ' + $arg))
  }
  elseif ($exe) {
    [void]$parts.Add($exe)
  }
  else {
    [void]$parts.Add('[ExecAction]')
  }
}
