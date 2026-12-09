//! Windows observation and guarded mutation for PowerShell logging policy.

use crate::{PlatformError, registry};
use baselineops_capabilities::{
    ModuleNamesSnapshot, PowerShellLoggingHiveSnapshot, PowerShellLoggingObservation, ValueSnapshot,
};
use registry::{RegistryLocation, RegistryRead, RegistryValue, RegistryValueName};

/// Maximum numbered module-name values supported by the Windows allowlist.
pub const MAX_MODULE_NAMES: u16 = baselineops_capabilities::MAX_MODULE_NAMES;

/// A complete or intentionally missing `ModuleNames` enumeration result.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ModuleNamesRead {
    /// Numeric values captured from the allowlisted `ModuleNames` key.
    pub values: std::collections::BTreeMap<u16, String>,
    /// True only when enumeration completed without unknown values or types.
    pub complete: bool,
}

impl ModuleNamesRead {
    /// Construct the complete empty snapshot for an absent `ModuleNames` key.
    #[must_use]
    pub const fn missing() -> Self {
        Self {
            values: std::collections::BTreeMap::new(),
            complete: true,
        }
    }
}

/// Observe the typed PowerShell policy locations. HKCU is optional and never mutated.
///
/// # Errors
///
/// Returns an error for access failure, unsupported types, or a non-Windows host.
pub fn observe_powershell_logging(
    include_hkcu: bool,
) -> Result<PowerShellLoggingObservation, PlatformError> {
    let hklm = read_hive(false)?;
    let hkcu = include_hkcu.then(|| read_hive(true)).transpose()?;
    Ok(PowerShellLoggingObservation { hklm, hkcu })
}

fn read_hive(current_user: bool) -> Result<PowerShellLoggingHiveSnapshot, PlatformError> {
    let module_names = read_module_names(current_user)?;
    read_hive_values(current_user, module_names)
}

fn read_module_names(current_user: bool) -> Result<ModuleNamesSnapshot, PlatformError> {
    Ok(if current_user {
        ModuleNamesSnapshot {
            values: std::collections::BTreeMap::default(),
            complete: false,
        }
    } else {
        let values = registry::list_hklm_module_names()?;
        ModuleNamesSnapshot {
            values: values.values,
            complete: values.complete,
        }
    })
}

fn read_hive_values(
    current_user: bool,
    module_names: ModuleNamesSnapshot,
) -> Result<PowerShellLoggingHiveSnapshot, PlatformError> {
    Ok(PowerShellLoggingHiveSnapshot {
        enable_transcription: read_dword(
            current_user,
            RegistryLocation::PowerShellTranscription,
            RegistryValueName::EnableTranscripting,
        )?,
        transcript_output_directory: read_string(
            current_user,
            RegistryLocation::PowerShellTranscription,
            RegistryValueName::OutputDirectory,
        )?,
        enable_invocation_header: read_dword(
            current_user,
            RegistryLocation::PowerShellTranscription,
            RegistryValueName::EnableInvocationHeader,
        )?,
        enable_script_block_logging: read_dword(
            current_user,
            RegistryLocation::PowerShellScriptBlockLogging,
            RegistryValueName::EnableScriptBlockLogging,
        )?,
        enable_script_block_invocation_logging: read_dword(
            current_user,
            RegistryLocation::PowerShellScriptBlockLogging,
            RegistryValueName::EnableScriptBlockInvocationLogging,
        )?,
        enable_module_logging: read_dword(
            current_user,
            RegistryLocation::PowerShellModuleLogging,
            RegistryValueName::EnableModuleLogging,
        )?,
        module_names,
    })
}

fn read_policy(
    current_user: bool,
    location: RegistryLocation,
    name: RegistryValueName,
) -> Result<RegistryRead, PlatformError> {
    if current_user {
        registry::read_hkcu_value(location, name)
    } else {
        registry::read_hklm_value(location, name)
    }
}

fn read_dword(
    current_user: bool,
    location: RegistryLocation,
    name: RegistryValueName,
) -> Result<ValueSnapshot<u32>, PlatformError> {
    dword(&read_policy(current_user, location, name)?)
}

fn read_string(
    current_user: bool,
    location: RegistryLocation,
    name: RegistryValueName,
) -> Result<ValueSnapshot<String>, PlatformError> {
    string(read_policy(current_user, location, name)?)
}

fn dword(read: &RegistryRead) -> Result<ValueSnapshot<u32>, PlatformError> {
    match read {
        RegistryRead::Missing => Ok(ValueSnapshot::Missing),
        RegistryRead::Present(RegistryValue::Dword(value)) => Ok(ValueSnapshot::Value(*value)),
        RegistryRead::Present(_) => Err(PlatformError::TrustFailure(
            "PowerShell policy value is not REG_DWORD".into(),
        )),
    }
}

fn string(read: RegistryRead) -> Result<ValueSnapshot<String>, PlatformError> {
    match read {
        RegistryRead::Missing => Ok(ValueSnapshot::Missing),
        RegistryRead::Present(RegistryValue::String(value)) => Ok(ValueSnapshot::Value(value)),
        RegistryRead::Present(_) => Err(PlatformError::TrustFailure(
            "PowerShell policy value is not REG_SZ".into(),
        )),
    }
}
