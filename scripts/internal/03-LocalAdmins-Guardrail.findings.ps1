#requires -version 5.1
<#
.SYNOPSIS
  Turns the local Administrators observation into findings.
.DESCRIPTION
  Reports every unexpected or missing member, even when nothing may be removed or added.
#>

function Add-GuardrailFinding {
  param($RunState, [string]$Code, [string]$Severity, [string]$Message)
  Add-Finding -FindingList $RunState.Findings -Code $Code -Severity $Severity -Message $Message
}

function Get-GuardrailUnexpectedNote {
  param($RunState, $Member)
  if (-not $RunState.AllowDomainRemediation -and (Is-DomainLikePrincipal -MemberRecord $Member)) {
    return ' It is not a local account and is not removed without -AllowDomainRemediation.'
  }
  return ''
}

function Add-GuardrailStateFindings {
  param($RunState, [object[]]$Members)
  if (@($RunState.result.AllowSIDs).Count -eq 0) {
    Add-GuardrailFinding $RunState 'LocalAdmins-NoAllowList' 'Medium' 'There is no allow-list to compare with, so nothing is removed.'
  }
  foreach ($entry in @($RunState.result.UnresolvedAllowInput)) {
    Add-GuardrailFinding $RunState 'LocalAdmins-UnresolvedAllowEntry' 'Medium' "Allow-list entry could not be resolved, so nothing is removed: $entry"
  }
  foreach ($sid in @((Get-GuardrailMemberDiff -RunState $RunState -Members $Members).Add)) {
    Add-GuardrailFinding $RunState 'LocalAdmins-MissingMember' 'Medium' "Allowed account is not a member: $sid"
  }
  foreach ($member in $Members) {
    if (-not (Test-GuardrailUnexpectedMember -RunState $RunState -Member $member)) { continue }
    $note = Get-GuardrailUnexpectedNote -RunState $RunState -Member $member
    Add-GuardrailFinding $RunState 'LocalAdmins-UnexpectedMember' 'High' "Unexpected member: $($member.Name) ($($member.SID)).$note"
  }
}

function Add-GuardrailErrorFindings {
  param($RunState)
  $code = if ($RunState.MembersRead) { 'LocalAdmins-ChangeFailed' } else { 'LocalAdmins-NotChecked' }
  foreach ($message in @($RunState.result.Errors)) {
    Add-GuardrailFinding $RunState $code 'High' $message
  }
}
