<#
.SYNOPSIS
Proof file, summary, console report and result of the IOC sweep.

.DESCRIPTION
The proof file is written only into the protected evidence folder.
#>
function Save-IocRunProof {
  $reason = 'the evidence folder could not be prepared.'
  if (Test-IocEvidenceFolder) {
    try { Save-Json -InputObject $script:IocRun.Proof -Path $script:IocRun.OutFile -Depth 50; return }
    catch { $reason = $_.Exception.Message }
  }
  [void](Add-Finding -FindingList $script:IocRun.Findings -Code 'IOC-ProofNotWritten' -Severity 'Medium' -Message "The proof file was not written: $reason")
}

function Write-IocHealthEvent {
  param([string]$Token)
  if ($Token -eq 'OK') { Write-HealthEvent -Id 10000 -Msg ("IOC sweep: OK (no findings). Proof: $($script:IocRun.OutFile)") -Level 'Information' -Source 'IOC-Sweep-Defender'; return }
  $message = "IOC sweep: findings/errors detected. Proof: $($script:IocRun.OutFile)"
  if ($script:IocRun.Proof.Errors.Count -gt 0) { $message += ' | Errors: ' + ($script:IocRun.Proof.Errors -join ' | ') }
  Write-HealthEvent -Id 10010 -Msg $message -Level 'Warning' -Source 'IOC-Sweep-Defender'
}

# Indicator matches and errors fail the sweep; anything else that stayed open only warns.
function Get-IocResultToken {
  $failed = -not $script:IocRun.Ok -or $script:IocRun.FoundAny -or $script:IocRun.Proof.Errors.Count -gt 0
  return Get-OpenFindingResultToken -Findings $script:IocRun.Findings.ToArray() -Strict:$Strict -Failed:$failed
}

function Set-IocRunSummary {
  param([string]$Token)
  $proof = $script:IocRun.Proof
  $counts = [ordered]@{}; $total = 0
  foreach ($name in @('Files','Registry','Services','Tasks','Processes','Network')) { $counts[$name] = @($proof.Findings[$name]).Count; $total += $counts[$name] }
  $exitCode = Get-V2ExitCode -Result $Token
  $proof.Summary = @{ CatalogSource = $proof.Catalog.Source; FindingsTotal = $total; Files = $counts.Files; Registry = $counts.Registry; Services = $counts.Services; Tasks = $counts.Tasks; Processes = $counts.Processes; Network = $counts.Network; Actions = $proof.Actions.Count; Errors = $proof.Errors.Count; ExitCode = $exitCode; ProofFile = $script:IocRun.OutFile; EvidenceDir = $script:IocRun.EvidenceDir }
  return [pscustomobject]@{ Counts = $counts; ExitCode = $exitCode; Token = $Token }
}

function Write-IocRunHeader {
  param($Summary)
  $proof = $script:IocRun.Proof; Write-UiHeader 'IOC Sweep (Defender) - Result'; Write-KeyValue 'Time' $proof.Time -ValueStyle Gray; Write-KeyValue 'Host' $proof.Hostname -ValueStyle Gray; Write-KeyValue 'User' $proof.User -ValueStyle Gray
  $adminColor = if ($proof.IsAdmin) { [ConsoleColor]::Green } else { [ConsoleColor]::Yellow }; Write-KeyValue 'Admin' ([string]$proof.IsAdmin) -ValueStyle $adminColor
  $catalogColor = if ($proof.Catalog.Source -eq 'Default') { [ConsoleColor]::Yellow } else { [ConsoleColor]::Green }; Write-KeyValue 'Catalog' $proof.Catalog.Source -ValueStyle $catalogColor
  Write-KeyValue 'Scan' ("{0} -> {1}" -f (Get-OrDefault $proof.Scan.Requested 'n/a'), (Get-OrDefault $proof.Scan.Result 'n/a')) -ValueStyle Cyan; Write-KeyValue 'Proof' $script:IocRun.OutFile -ValueStyle Gray; Write-KeyValue 'Evidence' $script:IocRun.EvidenceDir -ValueStyle Gray; Write-UiLine ''
  $detail = @{ OK = 'No findings and no errors'; WARN = 'Open findings (check the result)'; FAIL = 'Indicator matches or errors (check the result)' }[$Summary.Token]
  Write-UiStatus -Label 'Overall status' -State $Summary.Token -Detail $detail
}

function Write-IocRunCounts {
  param($Summary)
  Write-UiLine ''; Write-UiLine 'Findings breakdown:' DarkGray
  foreach ($name in @('Files','Registry','Services','Tasks','Processes','Network')) { Write-IocCount -Name $name -Count $Summary.Counts[$name] }
  Write-UiLine ''; $actionColor = Get-IocCountColor $script:IocRun.Proof.Actions.Count; $errorColor = if ($script:IocRun.Proof.Errors.Count -gt 0) { [ConsoleColor]::Red } else { [ConsoleColor]::Green }; $exitColor = Get-IocCountColor $Summary.ExitCode
  Write-KeyValue 'Actions' ([string]$script:IocRun.Proof.Actions.Count) -ValueStyle $actionColor; Write-KeyValue 'Errors' ([string]$script:IocRun.Proof.Errors.Count) -ValueStyle $errorColor; Write-KeyValue 'ExitCode' ([string]$Summary.ExitCode) -ValueStyle $exitColor
  if ($script:IocRun.Proof.Errors.Count -gt 0) { Write-UiLine ''; Write-UiStatus -Label 'Error details' -State 'FAIL'; foreach ($errorMessage in $script:IocRun.Proof.Errors) { Write-UiBullet $errorMessage Red } }
}

function Get-IocCountColor { param([int]$Count); if ($Count -gt 0) { return [ConsoleColor]::Yellow }; return [ConsoleColor]::Green }
function Write-IocCount { param([string]$Name,[int]$Count); Write-UiBullet ("{0,-10}{1}" -f ("${Name}:"), $Count) (Get-IocCountColor $Count) }

function Write-IocRunConsole {
  param($Summary)
  Write-IocRunHeader -Summary $Summary; Write-IocRunCounts -Summary $Summary
}

function Invoke-IocSweep {
  Invoke-IocSweepWork
  Save-IocRunProof
  $token = Get-IocResultToken
  $summary = Set-IocRunSummary -Token $token
  Write-IocHealthEvent -Token $token
  Write-IocRunConsole -Summary $summary
  $script:IocRun.Token = $token
}
