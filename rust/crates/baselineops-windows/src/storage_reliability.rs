//! Fixed Windows Storage WMI observation for capability 35.

use crate::PlatformError;
use baselineops_capabilities::StorageReliabilityObservation;
#[cfg(windows)]
use baselineops_capabilities::{Observation, PhysicalDiskObservation, ReliabilityCounters};

#[cfg(any(windows, test))]
mod decode;

/// Observe physical-disk health and reliability counters without mutation.
///
/// Provider failures become incomplete evidence, so the policy layer cannot
/// infer a healthy disk from an unavailable controller or Storage namespace.
///
/// # Errors
///
/// Returns [`PlatformError::UnsupportedPlatform`] outside Windows.
pub fn audit_storage_reliability() -> Result<StorageReliabilityObservation, PlatformError> {
    #[cfg(windows)]
    {
        Ok(platform::audit())
    }
    #[cfg(not(windows))]
    {
        Err(PlatformError::UnsupportedPlatform)
    }
}

#[cfg(windows)]
mod platform {
    #![allow(unsafe_code, unsafe_op_in_unsafe_fn)]

    use super::decode::{self, WmiValue};
    use super::{Observation, PhysicalDiskObservation, ReliabilityCounters};
    use baselineops_capabilities::StorageReliabilityObservation;
    use std::collections::BTreeMap;

    use windows::Win32::Foundation::E_UNEXPECTED;
    use windows::Win32::System::Com::{
        CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx,
        CoSetProxyBlanket, CoUninitialize, EOAC_NONE, RPC_C_AUTHN_LEVEL_CALL,
        RPC_C_IMP_LEVEL_IMPERSONATE, SAFEARRAY,
    };
    use windows::Win32::System::Ole::{SafeArrayAccessData, SafeArrayUnaccessData};
    use windows::Win32::System::Variant::{
        VARENUM, VARIANT, VARIANT_0_0, VT_ARRAY, VT_BSTR, VT_EMPTY, VT_I4, VT_NULL, VT_UI1, VT_UI2,
        VT_UI4, VT_UI8, VariantClear,
    };
    use windows::Win32::System::Wmi::{
        IEnumWbemClassObject, IWbemClassObject, IWbemLocator, IWbemServices,
        WBEM_FLAG_FORWARD_ONLY, WBEM_FLAG_RETURN_IMMEDIATELY, WBEM_INFINITE, WbemLocator,
    };
    use windows::core::{BSTR, PCWSTR};

    const NAMESPACE: &str = r"ROOT\Microsoft\Windows\Storage";
    const DISKS: &str = "SELECT DeviceId, HealthStatus, OperationalStatus FROM MSFT_PhysicalDisk";
    const COUNTERS: &str = "SELECT DeviceId, Temperature, Wear, ReadErrorsTotal, WriteErrorsTotal, ReadErrorsUncorrected, WriteErrorsUncorrected FROM MSFT_StorageReliabilityCounter";
    const RPC_C_AUTHN_WINNT: u32 = 10;
    const RPC_C_AUTHZ_NONE: u32 = 0;
    const MAX_STATES: usize = 64;

    pub(super) fn audit() -> StorageReliabilityObservation {
        let physical_disks =
            unsafe { observe() }.map_or_else(decode::failed_read, Observation::Present);
        StorageReliabilityObservation { physical_disks }
    }

    unsafe fn observe() -> Result<Vec<PhysicalDiskObservation>, i32> {
        let _apartment = ComApartment::initialize()?;
        initialize_security()?;
        let services = services()?;
        let counters = read_counters(&services);
        read_disks(&services, &counters)
    }

    unsafe fn read_disks(
        services: &IWbemServices,
        counters: &Result<BTreeMap<String, ReliabilityCounters>, i32>,
    ) -> Result<Vec<PhysicalDiskObservation>, i32> {
        let mut disks = Vec::new();
        for object in query(services, DISKS)? {
            let id = string_property(&object, "DeviceId")?;
            disks.push(PhysicalDiskObservation {
                health_healthy: decode::field(property(&object, "HealthStatus"), decode::health),
                operational_ok: decode::field(
                    property(&object, "OperationalStatus"),
                    decode::operational,
                ),
                reliability: decode::reliability_of(&id, counters),
                id,
            });
        }
        Ok(disks)
    }

    unsafe fn read_counters(
        services: &IWbemServices,
    ) -> Result<BTreeMap<String, ReliabilityCounters>, i32> {
        Ok(query(services, COUNTERS)?
            .into_iter()
            .filter_map(|object| counter(&object).ok())
            .collect::<BTreeMap<_, _>>())
    }

    unsafe fn initialize_security() -> Result<(), i32> {
        crate::com_security::initialize_wmi_security().map_err(|error| code(&error))
    }

    unsafe fn services() -> Result<IWbemServices, i32> {
        let locator: IWbemLocator = CoCreateInstance(&WbemLocator, None, CLSCTX_INPROC_SERVER)
            .map_err(|error| code(&error))?;
        let empty = BSTR::new();
        let services = locator
            .ConnectServer(
                &BSTR::from(NAMESPACE),
                &empty,
                &empty,
                &empty,
                0,
                &empty,
                None,
            )
            .map_err(|error| code(&error))?;
        CoSetProxyBlanket(
            &services,
            RPC_C_AUTHN_WINNT,
            RPC_C_AUTHZ_NONE,
            PCWSTR::null(),
            RPC_C_AUTHN_LEVEL_CALL,
            RPC_C_IMP_LEVEL_IMPERSONATE,
            None,
            EOAC_NONE,
        )
        .map_err(|error| code(&error))?;
        Ok(services)
    }

    unsafe fn query(services: &IWbemServices, text: &str) -> Result<Vec<IWbemClassObject>, i32> {
        let enumeration: IEnumWbemClassObject = services
            .ExecQuery(
                &BSTR::from("WQL"),
                &BSTR::from(text),
                WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY,
                None,
            )
            .map_err(|error| code(&error))?;
        let mut values = Vec::new();
        loop {
            let mut object: [Option<IWbemClassObject>; 1] = [None];
            let mut returned = 0_u32;
            enumeration
                .Next(WBEM_INFINITE, &mut object, &raw mut returned)
                .ok()
                .map_err(|error| code(&error))?;
            if returned == 0 {
                break;
            }
            values.push(object[0].take().ok_or(E_UNEXPECTED.0)?);
        }
        Ok(values)
    }

    unsafe fn counter(object: &IWbemClassObject) -> Result<(String, ReliabilityCounters), i32> {
        let number = |name| decode::field(property(object, name), decode::unsigned);
        Ok((
            string_property(object, "DeviceId")?,
            ReliabilityCounters {
                temperature_c: decode::field(property(object, "Temperature"), decode::temperature),
                wear_percent_remaining: decode::field(
                    property(object, "Wear"),
                    decode::wear_remaining,
                ),
                uncorrectable_errors: decode::sum(
                    number("ReadErrorsUncorrected"),
                    number("WriteErrorsUncorrected"),
                ),
                read_errors: number("ReadErrorsTotal"),
                write_errors: number("WriteErrorsTotal"),
            },
        ))
    }

    unsafe fn string_property(object: &IWbemClassObject, name: &str) -> Result<String, i32> {
        match property(object, name)? {
            WmiValue::Text(text) => Ok(text),
            _ => Err(E_UNEXPECTED.0),
        }
    }

    unsafe fn property(object: &IWbemClassObject, name: &str) -> Result<WmiValue, i32> {
        let mut value = VARIANT::default();
        let wide = wide(name);
        object
            .Get(PCWSTR(wide.as_ptr()), 0, &raw mut value, None, None)
            .map_err(|error| code(&error))?;
        let result = variant_value(&variant_body(&value));
        let _ = VariantClear(&raw mut value);
        Ok(result)
    }

    unsafe fn variant_value(body: &VARIANT_0_0) -> WmiValue {
        // SAFETY: each union field is read only under its matching VARTYPE, while
        // the owning VARIANT is still alive.
        match body.vt {
            VT_NULL | VT_EMPTY => WmiValue::Null,
            VT_UI1 => WmiValue::Unsigned(u64::from(body.Anonymous.bVal)),
            VT_UI2 => WmiValue::Unsigned(u64::from(body.Anonymous.uiVal)),
            VT_UI4 => WmiValue::Unsigned(u64::from(body.Anonymous.ulVal)),
            VT_UI8 => WmiValue::Unsigned(body.Anonymous.ullVal),
            VT_I4 => WmiValue::Signed(i64::from(body.Anonymous.lVal)),
            VT_BSTR => {
                WmiValue::Text((*(&raw const body.Anonymous.bstrVal).cast::<BSTR>()).to_string())
            }
            VARENUM(kind) if kind == VT_ARRAY.0 | VT_I4.0 => {
                long_array(body.Anonymous.parray).map_or(WmiValue::Other, WmiValue::List)
            }
            _ => WmiValue::Other,
        }
    }

    unsafe fn long_array(array: *mut SAFEARRAY) -> Option<Vec<i64>> {
        // SAFETY: the VARIANT that owns the array is still alive, and a
        // one-dimensional `VT_I4` array stores `cElements` contiguous `i32`.
        let count = match array.as_ref() {
            Some(header) if header.cDims == 1 => header.rgsabound[0].cElements,
            _ => return None,
        };
        let count = usize::try_from(count)
            .ok()
            .filter(|count| *count <= MAX_STATES)?;
        let mut data = std::ptr::null_mut();
        SafeArrayAccessData(array, &raw mut data).ok()?;
        let states = (!data.is_null()).then(|| {
            std::slice::from_raw_parts(data.cast::<i32>(), count)
                .iter()
                .map(|state| i64::from(*state))
                .collect()
        });
        let _ = SafeArrayUnaccessData(array);
        states
    }

    unsafe fn variant_body(value: &VARIANT) -> VARIANT_0_0 {
        std::ptr::read_unaligned(std::ptr::from_ref(&value.Anonymous).cast::<VARIANT_0_0>())
    }
    fn code(error: &windows::core::Error) -> i32 {
        error.code().0
    }
    fn wide(value: &str) -> Vec<u16> {
        value.encode_utf16().chain(Some(0)).collect()
    }
    struct ComApartment;
    impl ComApartment {
        fn initialize() -> Result<Self, i32> {
            let status = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
            if status.is_ok() {
                Ok(Self)
            } else {
                Err(status.0)
            }
        }
    }
    impl Drop for ComApartment {
        fn drop(&mut self) {
            unsafe {
                CoUninitialize();
            }
        }
    }
}
