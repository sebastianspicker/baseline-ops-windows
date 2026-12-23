#requires -version 5.1
<#
.SYNOPSIS
  Supports local Administrators policy and member observation.
.DESCRIPTION
  Preserves bounded allow-list loading, identity resolution, provider fallbacks, and result fields.
#>

function Get-Config {
  [CmdletBinding()]
  param([string]$Path)

  return Read-RequiredJsonFile -Path $Path
}

function Get-GuardrailAllowedEntries {
  param($Json)
  $section = $Json.PSObject.Properties['LocalAdmins']
  $holder = if ($section -and $section.Value -and $section.Value.PSObject.Properties['Allowed']) { $section.Value } else { $Json }
  $allowed = $holder.PSObject.Properties['Allowed']
  if (-not $allowed) { throw 'Allow-list cannot be used: there is no "Allowed" list at the top level or under LocalAdmins.' }
  $entries = @($allowed.Value)
  if (@($entries | Where-Object { $_ -isnot [string] }).Count -gt 0) { throw 'Allow-list cannot be used: every entry of "Allowed" must be a string.' }
  return $entries
}

function Read-AllowList {
  [CmdletBinding()]
  param(
    [string]$AllowListPath,
    [string[]]$Extra
  )

  $all = @()
  if ($AllowListPath) {
    $all += @(Get-GuardrailAllowedEntries -Json (Read-RequiredJsonFile -Path $AllowListPath -Label 'Allow-list'))
  }
  $all += @($Extra | Where-Object { $null -ne $_ })

  # Return strings only
  return @(
    $all |
      ForEach-Object { $_.Trim() } |
      Where-Object { $_ -ne '' } |
      Sort-Object -Unique
  )
}

function Resolve-ToSid {
  [CmdletBinding()]
  param([Parameter(Mandatory)] [string]$IdOrName)

  # SID string input?
  try {
    if ($IdOrName -match '^S-\d-\d+-.+$') {
      return (New-Object System.Security.Principal.SecurityIdentifier($IdOrName)).Value
    }
  }
  catch {
    Write-Verbose ("SID literal resolution failed for '{0}': {1}" -f $IdOrName, $_.Exception.Message)
    return $null
  }

  # NTAccount -> SID
  try {
    $nt = New-Object System.Security.Principal.NTAccount($IdOrName)
    $sid = $nt.Translate([System.Security.Principal.SecurityIdentifier])
    return $sid.Value
  }
  catch {
    # Local shorthand ".\Name"
    try {
      if ($IdOrName -match '^[.\\]+') {
        $name = $IdOrName -replace '^[.\\]+', ''
        $lu = Get-LocalUser -Name $name -ErrorAction Stop
        return $lu.SID.Value
      }
    }
    catch {
      Write-Verbose ("Local user shorthand resolution failed for '{0}': {1}" -f $IdOrName, $_.Exception.Message)
    }
  }

  return $null
}

function Get-BuiltinAdministratorSid {
  [CmdletBinding()]
  param()

  # RID 500 -> SID ends with -500
  try {
    $adm = Get-LocalUser | Where-Object { $_.SID.Value -match '-500$' } | Select-Object -First 1
    if ($adm) {
      return $adm.SID.Value
    }
  }
  catch {
    Write-Verbose ("Builtin Administrator SID lookup failed: {0}" -f $_.Exception.Message)
  }

  return $null
}

function Get-AdministratorsGroupName {
  [CmdletBinding()]
  param()

  $sidObj = New-Object System.Security.Principal.SecurityIdentifier($script:AdministratorsGroupSid)
  $nt = $sidObj.Translate([System.Security.Principal.NTAccount]).Value
  return ($nt -split '\\', 2)[1]
}

function Get-GuardrailMemberSid {
  param($RawMember)
  $sidString = $null
  try {
    if ($RawMember.SID -and $RawMember.SID.Value) {
      $sidString = [string]$RawMember.SID.Value
    }
  }
  catch {
    Write-Verbose ("Member SID.Value read failed: {0}" -f $_.Exception.Message)
  }
  if (-not $sidString) {
    try {
      if ($RawMember.SID) {
        $sidString = [string]$RawMember.SID
      }
    }
    catch {
      Write-Verbose ("Member SID fallback read failed: {0}" -f $_.Exception.Message)
    }
  }

  return $sidString
}

function Get-GuardrailMemberName {
  param($RawMember)
  $name = $null
  try {
    $name = [string]$RawMember.Name
  }
  catch {
    Write-Verbose ("Member Name read failed: {0}" -f $_.Exception.Message)
  }
  if ([string]::IsNullOrWhiteSpace($name)) {
    try {
      $name = [string]$RawMember.ToString()
    }
    catch {
      Write-Verbose ("Member ToString fallback failed: {0}" -f $_.Exception.Message)
    }
  }
  return $name
}

function ConvertTo-AdminMemberRecord {
  [CmdletBinding()]
  param(
    [Parameter(Mandatory)] $RawMember,
    [Parameter(Mandatory)] [string]$GroupName,
    [Parameter(Mandatory)] [ValidateSet('LocalAccounts', 'ADSI')] [string]$Provider
  )

  $sidString = Get-GuardrailMemberSid -RawMember $RawMember
  $name = Get-GuardrailMemberName -RawMember $RawMember

  $principalSource = $null
  try {
    $principalSource = [string]$RawMember.PrincipalSource
  }
  catch {
    Write-Verbose ("Member PrincipalSource read failed: {0}" -f $_.Exception.Message)
  }

  $objectClass = $null
  try {
    $objectClass = [string]$RawMember.ObjectClass
  }
  catch {
    Write-Verbose ("Member ObjectClass read failed: {0}" -f $_.Exception.Message)
  }

  [pscustomobject]@{
    PSTypeName = 'LocalAdmins.Guardrail.Member'
    GroupName = $GroupName
    Provider = $Provider
    Name = $name
    SID = $sidString
    PrincipalSource = $principalSource
    ObjectClass = $objectClass
  }
}

function Get-AdministratorsGroupMembers {
  [CmdletBinding()]
  param( [Parameter(Mandatory)] [string]$GroupName)

  # Prefer LocalAccounts for best fidelity.
  try {
    $raw = Get-LocalGroupMember -Group $GroupName -ErrorAction Stop
    foreach ($m in $raw) {
      ConvertTo-AdminMemberRecord -RawMember $m -GroupName $GroupName -Provider 'LocalAccounts'
    }
    return
  }
  catch {
    # ADSI fallback enumeration
    $grp = [ADSI]"WinNT://$env:COMPUTERNAME/$GroupName,group"
    $grp.Invoke("Members") | ForEach-Object {
      $path = $_.GetType().InvokeMember("ADsPath", 'GetProperty', $null, $_, $null)
      ConvertTo-AdminMemberRecord -RawMember (ConvertFrom-GuardrailAdsiMember -Path $path -Sid (Get-GuardrailAdsiSid -Member $_)) `
        -GroupName $GroupName -Provider 'ADSI'
    }
  }
}

function Get-GuardrailAdsiSid {
  param($Member)
  try {
    $bytes = $Member.GetType().InvokeMember('objectSid', 'GetProperty', $null, $Member, $null)
    return (New-Object System.Security.Principal.SecurityIdentifier($bytes, 0)).Value
  }
  catch {
    Write-Verbose ("ADSI member objectSid read failed: {0}" -f $_.Exception.Message)
  }
  return $null
}

function Get-GuardrailAdsiSource {
  param([string[]]$Parts)
  if ($Parts[0] -eq 'AzureAD') { return 'Microsoft Entra group' }
  if ($Parts[0] -eq 'MicrosoftAccount') { return 'Microsoft Account' }
  # An entry without a name (orphaned SID) cannot be placed, so it is protected like a domain member.
  if ($Parts.Count -lt 2) { return 'Unknown' }
  if ($Parts[-2] -eq $env:COMPUTERNAME) { return 'Local' }
  return 'Active Directory'
}

function ConvertFrom-GuardrailAdsiMember {
  param([Parameter(Mandatory)][string]$Path, [string]$Sid)
  # On a domain member the path is DOMAIN/COMPUTER/name, so the account's authority is the second to last part.
  $parts = @(($Path -replace '^WinNT://', '') -split '/')
  if (-not $Sid -and $parts[-1] -match '^S-\d(-\d+)+$') { $Sid = $parts[-1] }
  return [pscustomobject]@{
    Name = @($parts | Select-Object -Last 2) -join '\'
    ObjectClass = 'UserOrGroup'
    PrincipalSource = Get-GuardrailAdsiSource -Parts $parts
    SID = $Sid
  }
}

function Is-DomainLikePrincipal {
  [CmdletBinding()]
  param([Parameter(Mandatory)] $MemberRecord)

  # Only a member that Windows itself calls Local is a local account. Everything else (Active Directory,
  # Entra ID, Microsoft account, Unknown, no value) stays unless -AllowDomainRemediation is given.
  if ([string]$MemberRecord.SID -like 'S-1-12-1-*') {
    return $true
  }
  return ([string]$MemberRecord.PrincipalSource).Trim() -ne 'Local'
}

function Get-GuardrailResult {
  [CmdletBinding()]
  param($RunState, [Parameter(Mandatory)] [string]$GroupName)

  [pscustomobject]@{
    PSTypeName = 'LocalAdmins.Guardrail.Result'
    Timestamp = (Get-Date).ToString('o')
    ComputerName = $env:COMPUTERNAME
    GroupName = $GroupName

    Remediate = [bool]$RunState.Remediate
    AllowDomainRemediation = [bool]$RunState.AllowDomainRemediation

    ConfigLoaded = $false
    AllowListPathUsed = $null

    AllowInput = @()
    AllowResolved = @()  # objects: Input, SID
    AllowSIDs = @()
    UnresolvedAllowInput = @()

    BuiltinAdminSid500 = $null
    AlwaysKeepSIDs = @()

    FailSafeNoRemove = $false
    DriftDetected = $false
    PostCompliant = $null

    MembersBefore = @()
    MembersAfter = @()

    ToAddSIDs = @()
    ToRemove = @()  # member records

    AddedSIDs = @()
    RemovedIds = @()

    Errors = @()

    EventId = $null
    EventLevel = $null
    EventMessage = $null
  }
}

. (Join-Path $PSScriptRoot '03-LocalAdmins-Guardrail.runtime.ps1')
. (Join-Path $PSScriptRoot '03-LocalAdmins-Guardrail.findings.ps1')
