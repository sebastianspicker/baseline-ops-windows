# Changelog

Release notes for BaselineOps. Versioned entries describe behavior at the time
of that release; use the README and current guides for today's requirements.

## [Unreleased]

Target alpha: `v2.3.0-alpha.1`.

### Added

- Alpha Windows Forms launcher for running scripts and profiles, with
  asynchronous script discovery, remediation review, integrity checks, a stop
  control for child processes, and size limits on live and saved output.
- Versioned JSON messages between the launcher and its worker, with isolated
  tests for argument safety, manifest validation, output capture, and final
  run states.
- Launcher guide covering supported actions and the Windows form,
  accessibility, DPI, and manual UI checks still needed.
- Public alpha release guide covering package contents, checksum and
  attestation verification, protected Windows installation, and the manual
  publication sequence.
- Checksum-pinned Windows installation guidance that establishes an
  Administrators-owned, non-user-writable Program Files root before any
  privileged repository code executes.

- Logo, page icon and link preview. The symbol is four bars on a line, one of
  them below it, like the `p` in the name.
- The browser tour shows all 52 capabilities as bars and as an index that can be
  filtered, both generated from the scripts (`dev/demo-capabilities.ps1`).

### Changed

- The browser tour and the launcher share one design: neutral grey controls,
  white reading areas, and navy for anything that can be used. In the tour, amber
  and red appear in results only. The launcher window has an icon of its own.
- The README screenshots show only the tour window, at a readable size.
- **`00-Copy-Local` deploys only with `-Mode Remediate`.** Audit, the default,
  installs nothing and says so. A staging folder that already exists with
  another owner or access list is refused, no longer repaired; leftover staging
  folders are findings. The copy is compared with the checked commit by hash
  before the switch, a run that is stopped in the middle restores the previous
  version, and the destination must be on a local drive.
- **An input file that is given but cannot be used ends the run with `FAIL`
  before the first change**, in Audit and in Remediate. This applies to
  configurations, catalogs, allow-lists and profiles that are missing, empty,
  invalid or hold an unknown value. Without such a path the documented defaults
  apply as before. Because one configuration file can serve several scripts, a
  field that a script does not know is ignored unless noted below.
- An export path that cannot be written is the finding `EXPORT-Failed`; the run
  still returns its result, with the old values of everything it changed.
- The result line of the console summary ignores findings that the run resolved
  and shows at least `WARN` for any other finding.
- **Results are decided the same way everywhere.** `Info` findings never change
  the result; any other open finding gives `WARN`, or `FAIL` with `-Strict`; a
  check or change that failed is never `OK`. Expect other results than before:
  some machines go from `OK` to `WARN` or `FAIL`, healthy ones from `WARN` to
  `OK`. Changes are read back, and only confirmed ones are reported as done.
- **Audit starts nothing.** It runs no Defender scan, certificate enrollment,
  time service or `wecutil qc`, and registers no event source. A capability
  that was asked for one of these in Audit reports a finding.
- Input files no longer decide where an elevated run writes, which network
  folders it reads, or the break-glass address, port and duration of the kill
  switch. These come from the command line or from fixed protected folders.
- The runner keeps the result of a capability that also wrote other output. It
  adds a finding, and the step is at least `WARN`.
- `01`: a rejected allow-list entry is a finding, and what it names is kept.
- `02`: an overdue or unknown password age is a finding; a rotation counts only
  when a newer password date was read.
- `03`: members are matched by the kind of account that Windows reports. Nothing
  is removed when an allowed member could not be added.
- `04`: Firefox policies are merged into the existing file after a backup.
- `07`: every action of a task is judged; quarantine copies are never
  overwritten.
- `08`: a healthy machine is `OK`; the address of the private source is checked.
- `09`: unreadable logs and a missing required update are findings; `-WhatIf`
  collects nothing. `10` reads these bundles again, also with nearly empty
  event logs: the 100:1 limit now applies only to entries above 10 MB unpacked.
- `11`: scans only in Remediate and only when asked; the default is no scan. No
  catalog gives `WARN`. File rules need a full path on a local drive. Evidence
  goes to `%ProgramData%\BaselineOpsForWindows\Evidence\IOC-Sweep`.
- `12`: the request is cleared only after the archive was checked; `false` and
  `0` in the catalog now count.
- `13`: `RunAsPPL` and `LsaCfgFlags` default to 2, enabled without UEFI lock. An
  existing lock stays, and no lock is set without an explicit value.
- `14`: an unknown setting in the catalog stops the run; the built-in inbound
  "Remote Desktop" rules are disabled in favour of the scoped rule; policy
  values that override local settings are reported.
- `15`: a required value that could not be read is a finding.
- `16`: a missing or stopped Sysmon is a finding; an update needs a saved copy of
  the current settings, and an event log is never made smaller. `17` warns when
  no rules are configured and enables the channel only in Remediate.
- `18`: rules are compared completely; a failed repair gives `FAIL`.
- `19`: blacklisted and unknown programs are findings, and every loaded user
  profile is read. `20` accepts superseding updates and a minimum build; its
  state file moved to `%ProgramData%\BaselineOpsForWindows\PatchReminder`.
- `21`: the isolation blocks existing allow rules too and is reported as active
  only after it was read back. A rollback task is registered first, a second
  activation is refused, and an incomplete one is taken back.
- `22`: an unknown setting or share stops the run before any change; every change
  is confirmed (skip with `-Force`) and read back.
- `23`: any volume that is not fully encrypted, unlocked and protected is a
  finding; one that cannot be read gives `FAIL`.
- `24`: `certutil -pulse` runs only with `-Mode Remediate` and after a
  confirmation. Enrollment errors and expired certificates are findings.
- `26`: critical events are included by default, and a failed query gives `FAIL`.
- `24` and `26`: the command line wins over the configuration file.
- `27`: an unavailable Defender, a quick scan that never ran and a running mode
  other than normal are findings. `28` to `30`: a failed query is never `OK`,
  and `29` reports a machine without any connection. In `30`, `-TopN` wins over
  the configuration file. `29` and `30` export comma-separated UTF-8; the
  settings for encoding and delimiter have no effect any more.
- `31`: module names are written the way PowerShell reads them, as value names,
  and names that are already set stay. The transcript folder is created with
  protection from the start: users can write to it but not read other users'
  transcripts. An existing folder that is less protected, or that holds such a
  folder, is refused; one created by an earlier version has to be removed first.
  The configuration cannot choose that folder, and `-TranscriptOutputDirectory`
  has to be a full path with a drive or server and without variables. Old values
  are recorded with their type.
- `32`: compares the policy in effect, including Group Policy, and names
  settings that Group Policy overrides. A settings file can only name a log file
  in the Windows firewall log folder; use `-LogFileName` for another folder. A
  log smaller than the wanted size is a finding, and a larger one is never made
  smaller. If a new log folder cannot be created, the old log path stays.
- `33`: compares audit subcategories by their identifier and settings by number,
  so it works on every Windows language. Findings such as "logon auditing is
  disabled" are resolved when the change fixed them.
- `34`: starts the time service only in Remediate with `-AutoStartService`, and
  reads the state on every Windows language. A machine that uses only its own
  clock is a finding. Values set by Group Policy win.
- `35`: values that a drive does not deliver stay empty instead of counting as 0,
  and the wear value is read as the used share.
- `36`: reads the state of backup writers on every Windows language. Their last
  error is text and is judged only in English and German; in other languages,
  different texts among healthy writers are a finding.
- `37`: reads the Remote Desktop setting of Group Policy first; an unknown state
  is always a finding, and a policy value that is text does not count.
- `38`: a missing setting is drift instead of a crash, a value of another
  registry type is drift, and unusable desired state stops the run before any
  change. That includes an empty text, `false` or a fraction for a number, which
  used to be written as 0. `-ConfigPath` now names the desired state, like
  `-DesiredJson`. Four more values that name programs are never written.
- `39` and `40`: the default is enabled without UEFI lock. An existing value of 1
  or 2 stays unless a target is given, and the prompt names the lock. Values set
  by Group Policy are reported and never written below. `39` also checks whether
  Credential Guard runs. `40` no longer accepts positional arguments, and before
  build 22621 it changes nothing unless the configuration asks for the lock.
- `44`: every Defender setting has its own confirmation and is read back; one
  that Windows ignores gives `FAIL`. On a server, Network Protection without
  `AllowNetworkProtectionOnWinServer` is a finding, because it does nothing.
- `42`: a setting that differs from the reference and a source that could not be
  read are findings. A reference file with unknown sections or fields gives
  `FAIL`, the firewall is read with the policy in effect, and values set by
  Group Policy are the ones compared.
- `43`: reads only the fixed local policy folders; `AdditionalPolicyRoots` is
  ignored with a finding. `LikelyActive` follows the enforcement state of Windows
  instead of files and events that every machine has. No policy, or one that
  only records, is a finding, and the EFI scan reads `EFI\Microsoft\Boot`.
- `45`: `wecutil qc` runs only in Remediate with `-IncludeWecutilCheck`; Audit
  only reads. The configuration cannot name another registry key for the report.
- `46`: a Secure Boot query that Windows refuses is `SB-NotChecked`, not disabled.
- `47`: a running hypervisor counts as virtualization, and a feature that the
  Windows edition does not have is only information, as is its missing policy.
- `48`: a mitigation that is not set follows the Windows default and is only
  information. `49`: a boot setting in another language is a finding instead of
  "off", and running memory integrity without the local value is accepted. `48`
  reports attack surface rules that block nothing.
- `50`: checks that the registered AMSI files are local and signed, and the switch
  that turns AMSI off for script files of the current user. A registry key that
  cannot be read is a finding, also in `42`.
- `51`: reads the AppLocker policy in effect, so audit-only is reported as such.
  A collection without rules is not enforced, whatever its setting says, also in
  Rust v3. Missing AppLocker commands are a finding.
- `52`: the Group Policy value and the server templates count before the registry
  values of the DNS client. A configured DNS server without a DoH template is a
  finding.
- `42`, `43` and `45` to `52` name a `-ConfigPath` or a Remediate mode that has no
  effect.
- `22`, `31`, `32`, `38`, `39`, `40` and `44` record the old value of everything
  they change in the result. `38`, `39`, `40` and `44` also write it to a file
  next to the export or output path, if there is one.
- Launcher: answering No, or a failed input check, starts nothing. An elevated
  launcher runs only from a local drive, and it refuses input files named in the
  advanced arguments that other users can change or that do not exist yet. A
  value in quotes cannot start with `-`; write `-Name:-value`.
- Rust v3 audits of Windows Update, Office and browsers, PowerShell logging and
  both firewall capabilities judge the desired state and return findings. Plans
  never weaken a stronger value and leave switches that are off unmanaged.
  Module names are only added unless `replace_module_names` is set, and log and
  transcript folders must be on a local drive.
- Rust v3 audits take the status of their worst finding. Checks that were not
  evaluated are at least a warning, and a result without a list of findings is a
  failure. Profile audits follow the dependencies and `continue_on_error`.
  Refused input exits with 4 and a cancelled approval with 5 instead of 1; an
  error after the approval exits with 1 and asks for a manual check. The codes
  are listed in `rust/README.md`.
- Rust v3 refuses expired profiles, duplicate keys in JSON, a support folder
  chosen by a profile, a profile on a mapped network drive, and a resource that
  no selected capability uses. `apply` accepts a relative plan path.
- Rust v3 plans keep a digest and a summary of large results. The approved digest
  stays the same while the state of the machine does, and a plan never outlives
  its profile. An approval that comes too late for the elevated worker is refused
  before anything changes.
- Rust v3 lists scripts 06, 07, 15 and 19 as partial again: some of their checks do
  not exist yet and are reported as not evaluated. No plan can be made from a
  profile that contains them.
- Rust v3 window: results name the capability and its findings, a new selection
  clears the old result, and Escape cancels.
- General verification now runs automatically on every push to `main` and for
  Dependabot-authored pull requests, with manual dispatch available. Security-only checks remain
  automatic. Pages and release publication require manual default-branch
  dispatch; releases require a validated tag at that exact commit.
- Updated the reviewed GitHub Actions pins and Playwright browser checks.
- Updated Rust ZIP handling to the patched 9.0.2 dependency, preserving the
  existing guarded extraction path and explicitly rejecting filename decoding
  errors returned by the new API.
- Updated Rust ZIP handling to 9.0.5, which fixes CVE-2026-115905
  (GHSA-m665-v7pm-7grj).
- The runners no longer default to `C:\install\mdm\ps1`. Without
  `-RootPath`, `00-Run-Local`, `00-Run-Profile` and `00-Run-Batch` use the
  root that contains them, and the launcher no longer falls back to that path.
  `00-Copy-Local` now requires `-DestinationRoot`. A standard user could
  create `C:\install` and have a non-elevated run that omitted `-RootPath`
  execute that tree.
- Restored the unreleased Rust v3 prototype with its own builds, releases,
  capability ledger, schemas, and native applications. PowerShell remains the
  supported product.
- Documented how the runners, capabilities, shared modules, and private
  Windows and native-process code depend on each other.
- WinGet remediation now requires explicit operator parameters to authorize
  installers and package sources. Audit mode never refreshes or adds sources.
- The source distribution, release artifacts, and local runtime identifiers
  use the BaselineOps for Windows name.
- PowerShell verification now parses tool modules (`tools/*.psm1`) as well as
  tool scripts.
- Public-surface and secret checks now include untracked non-ignored files;
  public `docs/` content is restricted to an explicit reviewed allowlist.
- Documentation lint now checks tracked and untracked non-ignored Markdown for
  missing or mis-cased local targets, root escapes, and empty image alt text.
- Local test commands now include Pester's `-CI` switch so failures produce a
  failing exit code. Mode and profile-schema documentation matches the runners.
- Script-specific helpers live under `scripts/internal/`, with focused helper
  and sanitization tests under `tests/`.
- Release packaging now resolves a strict semantic version tag, verifies the
  exact tagged tree, lists every packaged file in a manifest, refuses asset
  replacement, and creates a prerelease when necessary.
- Operator documentation now separates standard-user package validation from
  privileged execution; elevated runners and the launcher are started only from
  the protected installation root.
- GitHub ownership, pull-request validation checks, generated release-note
  categories, and shell, YAML, and documentation checks now cover the alpha
  release files.
- Extracted the firewall baseline's catalog and normalization helpers into a
  script-specific internal helper without changing its parameters.
- Development-only tooling moved out of the shipped tree into `dev/`
  (`dev/ci-local.sh`, `dev/quality/`, `dev/demo/`, `dev/new-script.ps1`). The
  release ZIP now contains `tools/` whole, which holds only the launcher and
  the package checks; the scaffolding script `new-script.ps1` is no longer
  shipped. CI runs `dev/ci-local.sh` on Linux as the single portable gate.
- `dev/quality/tool-versions.psd1` is the single source of pinned tool
  versions; a test keeps workflow pins and PowerShell checksums consistent
  with it. Complexity limits live in `dev/quality/limits.psd1` (unchanged).
- The Rust oracle's v2 source closure now covers every
  `scripts/internal/<stem>.*.ps1` file, and `xtask verify` is the single owner
  of the digest binding.
- Capabilities no longer carry `Test-AllConditions`/`Test-AnyCondition`
  wrappers; conditions use `-and`/`-or` or named predicates. Complexity limits
  are unchanged.
- Removed unused shared-module functions (`Invoke-Schtasks`, `Invoke-Wecutil`,
  `Invoke-Git`, the event-log, scheduled-task, and registry-export helpers,
  eight unused `Registry.psm1` setters and getters, `Invoke-ScriptWithTiming`,
  `ConvertTo-V2Json`, `Test-SafeUrl`, and several unused console helpers and
  aliases) and stopped exporting functions used only inside their module.
- `14-SecureRemoteAccessGuardrails`: the built-in default catalog no longer
  enforces "Remote Desktop Users" membership (it used the placeholder
  `DOMAIN\RDP-Admins` with exact membership). Membership is enforced only from
  a catalog with a non-empty `AllowedGroups`, and members are never removed in
  a run where an allowed member could not be added.
- `22-SMB-Encryption-Enforcer`: a `-JsonPath` file can no longer switch the
  script to Remediate; JSON `Mode` values `Remediate`, `ServerGlobal` and
  `ShareOnly` are ignored with a warning (the last two still set the scope).
  JSON `Force` is ignored with a warning; only `-Force` on the command line
  skips confirmation prompts.
- `01-ASR-Defender-Allowlist`: Remediate stops with FAIL before any change
  when the allowlist JSON did not load and `-BaselineMode` was not passed, and
  when the session is not elevated. The help now states that `Minimum`
  removes ASR-only exclusions and Controlled Folder Access entries.
- `40-AddedLSAProtection-RunAsPPL-AuditRemediate`: Remediate stops with FAIL
  before any registry write when a supplied `-ConfigPath` cannot be loaded,
  instead of applying the default `RunAsPPL=1` (UEFI lock). The audit now
  compares RunAsPPL, and RunAsPPLBoot when managed, with the target.
- Scripts 31, 39, 40 and 44 compute their result from the state after a
  successful remediation: corrected findings are marked `Resolved` and Info
  findings no longer turn OK into WARN.
- `lib/Console.psm1` no longer exports the unused `Get-ConsoleColor`.
  `lib/External.psm1` exports `Get-GitWorkingTreeFiles`, now shared by
  `tools/verify.ps1` and `tools/secret-scan.ps1`.
- Rust v3: removed the unused engine orchestrator traits and the unused UNC
  opt-in of `PathPolicy` (UNC paths are always rejected). The worker delivers
  an apply result that finished just after its session deadline, with at most
  10 extra seconds for the final send; other control failures still discard it.

### Fixed

- Relative paths are resolved once against the PowerShell location for
  result files (`Save-Json`, `Save-Csv`), configuration and evidence paths
  (`Sanitize-Path`, `Sanitize-ConfigPath`, `Ensure-Directory`) and the report
  aggregator. After `Set-Location`, the path check and the write previously
  used different folders, and a correct relative `-ConfigPath` silently fell
  back to defaults. Paths of other providers (`Env:`, `HKLM:`) are rejected.
- `Test-PathTraversal` no longer rejects paths with two one-letter folders in
  a row (for example `C:\Reports\a\b\out.json`).
- `01-ASR-Defender-Allowlist` returns FAIL with an `ASR-RemediationErrors`
  finding when Defender changes fail, instead of OK.
- `16-Sysmon-Config-Updater` keeps the stored runtime-config hash unless a
  verified apply replaced it, so a drifted config is no longer adopted as the
  new baseline after one audit, and `-WhatIf` runs write no state.
- `02-LAPS-Hygiene` asks `ShouldProcess` before rotating the LAPS password;
  `-WhatIf` no longer rotates or reports a rotation.
- `07-ScheduledTasks-Hygiene` reports "Exported"/"Disabled" only for actions
  that ran and no longer disables a task whose XML backup failed; a failed
  backup is reported as drift.
- `tools/secret-scan.ps1` and `tools/verify.ps1` no longer drop file names
  that differ only in case from their scan lists.
- Scripts 39 and 44 accept a configuration file that sets only some keys.
- `Copy-ToEvidence` no longer fails when called without a quota total (as
  `11-IOC-Sweep-Defender` does), keeps both files when two sources flatten to
  the same name, and counts quota only for successful copies.
- `14-SecureRemoteAccessGuardrails` no longer reports removing firewall rules
  that did not exist and records the built-in RDP rules it disables;
  `40-AddedLSAProtection-RunAsPPL-AuditRemediate` reports a failed RunAsPPL
  delete as a write failure; `31-PowerShell-Logging-Baseline` no longer warns
  about provider properties while clearing module names.
- Rust v3: Windows exit codes such as `0xC0000005` are no longer collapsed to
  `-1`, archive extraction also rejects `CONIN$`, `CONOUT$`, superscript
  `COM`/`LPT` device names and device names followed by spaces (`CON .txt`),
  and a failed evidence write removes its partial file.

- `-OutputFormat Csv` no longer fails when a result has no findings; it
  writes an empty CSV file instead.
- `13-LSASS-CG-HVCI-VBS` reports an unsupported host as WARN unless
  `-Strict:$true` is passed, like every other capability, so the shipped
  `full-audit` and `compliance-full` profiles no longer fail there. On
  Windows the built-in strict runtime policy still applies by default.
- `27-Defender-Health-Audit` ignores `ExportPath` and `SkipAdminCheck` in its
  `-SettingsJsonPath` file, with a warning; only the command line can choose
  the CSV export destination or skip the admin check.
- `25-WinGet-Config-Baseline-Runner` ignores `Args` in its summary JSON, with
  a warning, and accepts only value-less WinGet switches in `-ExtraArgs`
  (`--verbose`, `--verbose-logs`, `--nowarn`, `--ignore-warnings`,
  `--suppress-initial-details`, `--disable-interactivity`,
  `--accept-configuration-agreements`, `--no-proxy`). The previous flag
  blocklist could be bypassed with attached values such as `-oC:\path`.
- The launcher now also rejects abbreviated launcher-owned parameter names
  (for example `-OutputP` or `-Mo`) and the `-wi`/`-cf` aliases in advanced
  arguments; PowerShell would have bound them to the reserved parameters.
- `00-Copy-Local` refuses to replace an existing `scripts\` or `lib\` folder
  unless the destination already holds a BaselineOps kit
  (`scripts\00-Run-Local.ps1`), so a mistyped `-DestinationRoot` cannot
  remove unrelated folders.
- `00-Copy-Local` validates the repository URL, the Git executable and
  `-RepoPath` before it creates the destination or changes its ACL.
- `00-Copy-Local` resets the owner of its `%ProgramData%` staging folders to
  Administrators and refuses a staging root with any other owner, so a
  standard user who pre-creates the folder cannot rewrite its ACL.
- `00-Copy-Local` stages the incoming `scripts\` and `lib\` inside the
  destination root, so replacing them is a same-volume rename even when the
  destination is on another drive than `%ProgramData%`. Previously a failure
  during the cross-volume move could leave a partial deployment.
- `00-Report-Aggregate` reports each `-InputPath` entry that does not exist
  as an `Aggregate-MissingInput` finding, counted with the rejected inputs,
  so a mistyped path yields WARN (FAIL with `-Strict`) instead of OK over
  partial data.
- `33-AdvancedAuditPolicy-Audit` remediation passes the subcategory to
  `auditpol /set` without literal quote characters, which reached
  `auditpol` verbatim and made every `/set` fail.
- The launcher log and results view no longer add a blank line after each
  block of child output or split a line that arrives in two reads.
- `tools/Launcher-GUI.Catalog.ps1` and `tools/Launcher-GUI.View.ps1` are
  saved with a UTF-8 byte order mark, so Windows PowerShell 5.1 shows their
  `…` and `·` characters correctly instead of garbled text.
- The launcher results view lifts the 32,767-character text box limit, so
  long runs keep appending up to the documented 10,000-line view.
- `09-SupportBundle` can run its `systeminfo`, `ipconfig /all`, `route print`,
  `netsh winhttp show proxy` and `whoami /all` reports again: the five System32
  tools are now on the executable allowlist (resolved only from System32).
- The launcher offers Remediate for `24-Cert-AutoEnrollment-Health`, which
  implements it. Mode detection now also recognises a comparison of a state
  object's `.Mode`; no other script changes.
- The launcher offers Remediate for every capability that implements it. Mode
  detection now also reads the capability's private helpers under
  `scripts\internal\` and recognises the derived-Remediate context and
  negative mode guards; it previously refused Remediate for about half of the
  remediation-capable scripts.
- The launcher's validation-to-launch file locks and ACL checks now cover the
  kit root and its `scripts`, `lib`, `tools` and `examples` trees instead of
  every file under the root, so a run from a Git checkout no longer scans and
  locks `.git`, build output or caches, or fails on a link inside them.
- `25-WinGet-Config-Baseline-Runner` ignores `ConfigPath` in its summary
  JSON, with a warning; the WinGet configuration file that `winget configure`
  applies must be passed with `-ConfigPath`.
- `00-Run-Batch -PassThru` no longer throws after the batch has run; it
  returns the profile result and keeps the profile's exit code.
- Launcher operations passed their parameter table as one positional
  argument, and relayed output polluted the worker exit code; the worker now
  splats parameters and returns the child exit code exactly.
- `18-Firewall-Baseline` no longer throws on remediation (unbound `-Remediate`
  arguments) and applies profile logging settings again; `32-Firewall-
  Logging-Audit` honors `ShouldProcess` again; `24-Cert-AutoEnrollment-Health`
  console summaries no longer throw; `07-ScheduledTasks-Hygiene` no longer
  reads undefined defaults; `12-Suspicious-Artifact-Grabber` compares the
  suspicious count correctly.
- `02-LAPS-Hygiene` (`dsregcmd`) and `45-WEF-Client-Forwarding-Readiness-Audit`
  (`wecutil`) now run native tools through `External.psm1` with exact
  resolution, timeouts, and bounded output.
- `45-WEF-Client-Forwarding-Readiness-Audit -IncludeWecutilCheck` now honors
  `-WhatIf`/`-Confirm` before running `wecutil qc /q`, which changes the
  Windows Event Collector service configuration, and reports a non-zero exit.
- `17-Sysmon-Rule-Drift-Sensor` now locks and ACL-checks every file that the
  privileged `16-Sysmon-Config-Updater` launch loads, not only its helpers.
- Profile steps whose dependencies are satisfied now run in declaration order;
  the scheduler previously skipped the step after each completed one.
- The release-package `tools/verify.ps1` check no longer fails with a missing
  module when PSScriptAnalyzer is enabled.

- Windows native command workers now redirect and forward child stdout/stderr,
  preserve bounded UTF-8 output, and force text transport so Windows PowerShell
  5.1 first-use progress cannot contaminate results with CLIXML. Literal CLIXML
  child output remains unchanged.
- Windows PowerShell 5.1 compatibility now covers null/empty argument binding,
  single-item pipeline collections, bounded regex timeouts, result capture, and
  high-volume native output across runners and endpoint audit scripts.
- Strict profile `-WhatIf` runs now preview execution without making changes:
  every child step is skipped, the result is `WARN` / exit `2`, and the warning
  is not promoted to failure. Batch `-WhatIf` stops before workspace creation.
- Report aggregation now uses canonical on-disk path casing on Windows, and the
  verifier and secret scanner normalize relative `-RootPath` values before
  fallback discovery. Windows-specific Bash, ZIP, documentation, and Job Object
  fixtures are portable across both supported PowerShell hosts.
- Corrected all four shipped configuration examples to match the direct input
  contracts used by their scripts and documented the corresponding wrapper
  keys.
- Extended secret scanning to shell, JavaScript module, SVG, HTML, CSS, and
  properties files.
- Finding helpers no longer emit mutable lists into script result pipelines by
  default, and the ASR/Defender script suppresses event-log status booleans.
- Run-Local now preserves target parameter defaults when `ScriptArgs` is
  omitted instead of forwarding an empty positional string.
- Scheduled-task defaults no longer contain organization placeholder
  allowlists, and the support-bundle trigger now uses the BaselineOps registry
  namespace. Empty scheduled-task allowlists are accepted without creating a
  null regex entry.
- Generated script scaffolds now identify their unimplemented audit state and
  return `WARN` / exit `2` instead of reporting `OK` without domain checks.
- Removed silent probes for three nonexistent legacy files under a root
  `config/` directory. Supported configuration is supplied explicitly or uses
  the documented built-in defaults.
- The v2 result field `TimestampUtc` is now an ISO 8601 string on every
  PowerShell version (Windows PowerShell 5.1 previously serialized `/Date(...)/`).
- `Save-Csv` writes the union of all rows' columns instead of only the first
  row's, and stores nested objects and arrays as compact JSON.

## [2.2.0] - 2026-04-18

### Added in 2.2.0

- v2 UnsupportedHost platform guard added to all 49 numbered scripts
  (`01`–`49`). Every script now returns `Result=OK` with
  `Metadata.UnsupportedHost=true` when executed on a non-Windows host,
  preventing orchestration crashes during cross-platform CI smoke tests.
  Scripts 31 and 43 already had the guard; the remaining 47 are addressed
  in this release.
- `scripts/internal/` helper layer: extracted helper functions from
  three large scripts into dedicated dot-sourced files:
  `04-OfficeBrowser-Hardening-Proof.helpers.ps1` (~530 lines),
  `09-SupportBundle.helpers.ps1` (~577 lines),
  `12-Suspicious-Artifact-Grabber.helpers.ps1` (~677 lines).
  All three parent scripts are below the 800-line limit.
- `tests/scripts/InternalHelpers.Tests.ps1`: Pester coverage for helper pure
  functions, constructors, and symbol boundaries.
- `tests/scripts/ScriptLineBudget.Tests.ps1`: enforces an 800-line
  ceiling on all `scripts/NN-*.ps1` numbered scripts.
- 3 new security audit scripts (scripts 50–52):
  - `50-AMSI-Audit.ps1`: audits AMSI provider registration, detects known
    bypass artifacts, checks PowerShell Script Block Logging, and reports
    Windows Script Host AMSI integration status.
  - `51-AppLocker-Audit.ps1`: enumerates AppLocker effective policy per
    rule collection (Exe/Script/MSI/DLL/Appx), checks enforcement vs.
    AuditOnly mode, verifies Application Identity service state.
  - `52-DoH-Audit.ps1`: audits Windows DNS client DoH configuration
    (`EnableAutoDoh`), validates configured resolvers against known
    DoH-capable servers, and reports plaintext DNS fallback posture.

  All three follow the v2 result contract and pass `V2Contract.Tests.ps1`.
- `tests/lib/Sanitization.Tests.ps1`: Pester coverage for `Sanitize-Path`,
  `Read-ConfigWithDefaults`, and `ConvertTo-Hashtable`.
- Scripts 50–52 added to `examples/profiles/full-audit.json`.

### Changed in 2.2.0

- `#Requires -RunAsAdministrator` added to scripts 24, 32, 38, 39,
  40, and 44. These scripts already called `Require-Admin` at runtime;
  the directive makes the elevation requirement explicit at invocation and
  consistent with the rest of the elevated-script set (18, 22, 23, 31, 33).
- CI branch trigger (`ci.yml`) extended to also cover `feat/`
  branches (previously only `fix/` feature branches triggered CI).
- `scripts/README.md` audit table expanded: scripts 03, 04, 06, 13,
  14, 16, 18, and 22 added to the Audit table (they were listed only
  under Remediation despite supporting both modes). The `Internal Helpers`
  section added. Scripts 50–52 added to catalog.
- Updated the root `README.md` catalog to include all 52 scripts, adding rows
  50–52.
- The former future-script planning list marked AMSI, AppLocker, and DoH as
  completed after scripts 50–52 were implemented.
- Doc-comment whitespace cleaned up in scripts 02, 06–08, 10–11,
  14, 16–18: redundant blank lines between `.PARAMETER` entries removed.
- Switch parameter defaults cleaned up: removed redundant `= $false`
  defaults from `[switch]$EmitObject` in `09-SupportBundle.ps1` and
  `[switch]$ShowOkInConsole` in `18-Firewall-Baseline.ps1`
  (`PSAvoidDefaultValueSwitchParameter` compliance).

### Fixed in 2.2.0

- Stale line-budget markers were removed from scripts 04, 09, and 12 after
  their helpers were extracted.
- Missing `## [2.1.0] - 2026-04-11` version header added to CHANGELOG
  (the 2.1.0 content was present but had no version marker).

## [2.1.0] - 2026-04-11

### Added in 2.1.0

- 4 new security audit scripts: `46-SecureBoot-UEFI-Audit.ps1` (Secure Boot
  and UEFI firmware verification), `47-WDAG-Readiness-Audit.ps1` (Application
  Guard prerequisites), `48-ExploitProtection-Audit.ps1` (system/process
  exploit mitigations and ASR rules), `49-DriverSigning-Integrity-Audit.ps1`
  (driver signing enforcement and HVCI status). All use the v2 result contract
  and shared findings helpers.
- 4 new execution profiles: `full-audit.json` (all 49 audit scripts),
  `endpoint-health-check.json` (health-focused subset),
  `incident-response.json` (IR triage with DependsOn ordering),
  `compliance-full.json` (checks relevant to compliance reviews).
- `New-SafeFileName` function in `lib/Common.psm1` for sanitizing file
  names by replacing invalid characters.
- `CustomFields` parameter in `Write-ConsoleSummary` (`lib/Console.psm1`)
  for injecting domain-specific key-value lines into summary output.

### Changed in 2.1.0

- Expanded the Audit batch category with scripts
  (03, 04, 06, 07, 11, 13, 14, 18, 20, 22, 24, 31, 32, 34, 38, 39, 40, 41),
  6 scripts added to Remediation category (06, 07, 08, 25, 32, 38).
  3 previously omitted scripts (07, 24, 41) are now included in the appropriate
  categories.
- 13 scripts now use `New-FindingsList`/`Add-Finding`: 04, 05, 06, 07, 10, 14,
  15, 16, 20, 24, 25, 29, and 33. Adoption of the shared findings pattern
  increased from 47% to 82%.
- 7 scripts migrated to lib `Write-ConsoleSummary`: scripts 08, 27, 31, 33,
  34, 36, 41 replaced local Write-ConsoleSummary implementations with the
  canonical `lib/Console.psm1` version using `CustomFields`. ~330 lines removed.
- 9 local `Save-Json` variants consolidated: scripts 04, 05, 06, 07, 11,
  12, 15, 17, 20 replaced local JSON-write functions with canonical
  `lib/Serialization.psm1:Save-Json`. ~110 lines removed; all writes now
  include path-traversal guards.
- `Get-StatusColor` 'Note' mapping added to `lib/Console.psm1` regex
  normalizer, enabling drop-in replacement in script 08.

### Fixed in 2.1.0

- 3 previously omitted scripts (07-ScheduledTasks-Hygiene, 24-Cert-AutoEnrollment-Health,
  41-NTLM-Audit-Client) added to batch categories in `00-Run-Batch.ps1`.

## [2.0.2] - 2026-03-21

### Fixed in 2.0.2

- Input validation and native-command safety: auditpol subcategory input validation,
  registry key path allowlist enforcement, firewall RulePrefix validation, direct
  wevtutil calls replaced with `Invoke-Wevtutil` wrapper, driveId CIM filter escaping,
  dangerous winget `ExtraArgs` filtering, hardcoded WinRM CIM filter safety comment,
  SupportBundle wevtutil refactored to wrapper, `Export-ScheduledTask` path traversal
  check, environment variable expansion before traversal check in `Evidence.psm1`,
  `New-MdmScheduledTask` TaskName input validation, and Sysmon drift sensor
  ScriptPath validation.
- Static-analysis fixes: added
  `Set-StrictMode -Version Latest` to 3 scripts missing it, fixed `$null`
  ordering (`$LASTEXITCODE -eq $null` to
  `$null -eq $LASTEXITCODE`), removed unused variable assignments (`$eventLogReady`,
  `$canEventLog`), guarded `$InformationPreference = 'Continue'` override behind
  `$Quiet` check, removed 20 local function redefinitions replaced by lib imports.
- Consistent error reporting: 94 empty catch blocks annotated
  with `<# best-effort #>` across 19 scripts, 9 bare `throw` statements converted
  to `Add-Finding` + v2 FAIL result + `exit 1`, 3 silent catches in IOC-Sweep
  converted to `Write-Warning`, 4 bare re-throws replaced with v2 FAIL output.
- Path traversal checks: added `Assert-NoPathTraversal` for
  config-driven output paths in `09-SupportBundle.ps1` and `12-Suspicious-Artifact-Grabber.ps1`.

### Changed in 2.0.2

- Consistent error and result handling: `ErrorActionPreference = 'Stop'` added to
  10 scripts (now 100%), `exit 0` added to 40 scripts (now 100%), v2 output contract
  (`New-V2ResultObject` + `Write-ResultObject`) added to 44 scripts (94% coverage),
  1 script converted to `New-FindingsList`/`Add-Finding` pattern.
- Shared module cleanup: removed `Read-JsonConfig` from `Common.psm1`
  (sole caller migrated to `Read-JsonFileSafe`), removed `Write-JsonToFile` from
  `JsonCatalog.psm1` (consolidated on `Save-Json` with path-traversal guard),
  removed 8 local function copies across scripts (`Try-LoadJsonFile`, `Load-JsonFile`,
  `Read-Json`, `Read-JsonFile`, `Expand-Env`, `Ensure-Directory`).
- Hardcoded paths replaced with environment variables: `C:\Windows\` to
  `$env:SystemRoot`, `C:\Program Files\` to `$env:ProgramFiles`,
  `C:\Program Files (x86)\` to `${env:ProgramFiles(x86)}` across scripts 07,
  08, and 16.
- Resolved a `Write-Rule` name collision: renamed `Console.psm1`'s
  `Write-Rule` to `Write-DecorativeRule`; updated all internal and script callers.
- Resolved an `Invoke-Git` name collision: renamed local `Invoke-Git` in
  `00-Copy-Local.ps1` to `Invoke-GitCommand` to avoid collision with `External.psm1`.
- Moved `Has-Property` to `Common.psm1`: removed duplicate local
  definitions from `00-Run-Profile.ps1` and `00-Validate-Profile.ps1`.
- Removed a duplicate `Set-RegString`: removed local `Set-RegString` from
  `31-PowerShell-Logging-Baseline.ps1`; lib `Registry.psm1` version already imported.
- Console styling: replaced `DarkCyan`/`DarkYellow`/`DarkGray`
  `-ForegroundColor` calls with semantic `-Style` tokens (`Header`, `Warning`,
  `Muted`, `Accent`) in 6 scripts.

### Added in 2.0.2

- 176 new Pester tests (329 to 505): 7 new test files for previously untested
  lib modules (`Config`, `Results`, `JsonCatalog`, `Evidence`, `EventLog`,
  `External`, `Output`), 99 tests added to 6 existing test files (`Execution`,
  `Validation`, `Common`, `Console`, `Serialization`, `Registry`), 18 orchestration
  integration tests for `00-Validate-Profile`, `00-Run-Batch`, `00-Report-Aggregate`.
- Path traversal guards on config-driven output paths (`Assert-NoPathTraversal`).
- Has-Property extracted to `lib/Common.psm1` as a shared utility.

## [2.0.1] - 2026-03-17

### Fixed in 2.0.1

- Invoke-NativeProcess deadlock (`lib/Execution.psm1`): stdout/stderr
  `ReadToEnd()` was called after `WaitForExit()`, causing a pipe-buffer
  deadlock for child processes that emit more than ~64 KB. Fixed with async reads
  started before `WaitForExit()`.
- WQL injection (`scripts/02-LAPS-Hygiene.ps1`, `scripts/11-IOC-Sweep-Defender.ps1`):
  account name and service name values from registry/JSON config were interpolated
  directly into CIM filter strings without escaping single quotes. Fixed with
  `$value -replace "'", "''"` before filter construction.
- PowerShell code injection via scheduled task (`scripts/21-EmergencyKillSwitch.ps1`):
  `$TaskName` and `$RuleNames` from config JSON were embedded in a PowerShell
  heredoc that is base64-encoded and run elevated. Added input validation in
  `Schedule-AutoRollback` (TaskName must match `[a-zA-Z0-9\-_\\]+`; RuleNames
  must not contain single quotes) before heredoc construction.
- schtasks invocation hardened (`scripts/21-EmergencyKillSwitch.ps1`):
  converted bare-token schtasks call to array-based invocation.
- Runtime bugs in Output aliases (`lib/Output.psm1`, scripts):
  `Write-Ui -BlankLine` and `Write-Ui -Text` callers used parameters the
  wrapper did not expose; fixed to canonical `Write-BlankLine` and
  `Write-UiLine -Text`.
- CI: Pester exit code (`.github/workflows/ci.yml`): `Invoke-Pester`
  was called without `-CI`, so Pester 5 returned exit code 0 even when tests
  failed, allowing failing tests to pass CI. Added `-CI` flag.
- CI: Scorecard permissions (`.github/workflows/scorecard.yml`): replaced
  overly broad `permissions: read-all` with minimal
  `permissions: { contents: read }`; job-level write scopes already set
  correctly.

### Changed in 2.0.1

- Alias removal in Output.psm1: removed 16 alias wrapper functions
  (`Write-ConsoleKV`, `Write-UiKV`, `Write-UiKv`, `Write-UiKeyValue`,
  `Write-KV`, `Write-KvLine`, `Write-ConsoleKeyValue`, `Write-PrettyKeyValue`,
  `Write-ColorValue`, `Write-PrettyLine`, `Write-ColoredLine`, `Write-PrettyHeader`,
  `Write-Console`, `Write-HostLine`, `Write-Ui`, and one kept as `Write-Kv`).
  ~330 call-sites across 8 scripts updated to canonical names.
- Alias removal in Common.psm1: removed 5 alias functions (`Is-Admin`,
  `Test-IsAdministrator`, `Ensure-Dir`, `Ensure-Folder`, `Ensure-FolderForFile`).
  All call-sites updated to canonical names.
- Dead parameter removal in EventLog.psm1: removed `$EventLogReady` /
  `$CanEventLog` compatibility parameters from `Write-HealthEvent`; removed
  redundant `[Parameter(Mandatory = $false)]` annotations from `Ensure-EventSource`.
- Null-splat guard removed (`lib/Execution.psm1`): simplified `Invoke-ScriptWithTiming`
  to `& $ScriptPath @Arguments` (empty array splat is a no-op).
- Export-ModuleMember formatted (`lib/Output.psm1`): reformatted from a
  single 714-char line to a multi-line backtick-continued list.
- lib/README.md: removed stale alias reference for `Is-Admin`/`Ensure-Folder`.
- CI: Pester version pinned (`.github/workflows/ci.yml`): added
  `PESTER_VERSION: '5.7.1'` env, module cache step, and explicit install step
  to `test-windows` job (mirrors `verify` job's PSScriptAnalyzer pattern).
- Alias removal in Registry.psm1: removed `Get-RegValueSafe` forwarding
  wrapper; updated 3 call-sites in `scripts/34-TimeSync-Health.ps1` to
  `Get-RegValue`.
- Test coverage: added tests for `Assert-NoPathTraversal`, `Test-SafeUrl`,
  and `Test-PathUnderRoot` in `tests/lib/Validation.Tests.ps1`.

## [2.0.0] - 2026-02-27

### Added in 2.0.0

- New orchestration layer:
  - `scripts/00-Validate-Profile.ps1`
  - `scripts/00-Run-Profile.ps1`
  - `scripts/00-Run-Batch.ps1`
  - `scripts/00-Report-Aggregate.ps1`
- New shared modules:
  - `lib/Validation.psm1`
  - `lib/Execution.psm1`
  - `lib/Serialization.psm1`
- Example profiles under `examples/profiles/`.
- New module and orchestration tests.

### Changed in 2.0.0

- One-off migration helpers moved from `tools/` to `scripts/dev/`.
- Launcher GUI expanded for profile execution and output export.
- CI extended with Pester test jobs.
- Breaking changes to script mode selection:
  - `AuditOnly` removed from `Mode` validate sets.
  - legacy top-level `-Remediate` parameter removed from endpoint scripts.
  - remediation guarded via `-Mode Remediate` + `SupportsShouldProcess`.

### Fixed in 2.0.0

- `Get-FindingStats` now handles empty findings collections.
- Pester suite stabilized for non-Windows environments via OS-aware skips.
