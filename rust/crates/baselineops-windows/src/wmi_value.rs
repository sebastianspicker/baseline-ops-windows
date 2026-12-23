//! Value-only decoding of WMI `VARIANT` scalars and provider error codes.

use baselineops_capabilities::Observation;

const VT_EMPTY: u16 = 0;
const VT_NULL: u16 = 1;
const VT_I2: u16 = 2;
const VT_I4: u16 = 3;
const VT_UI1: u16 = 17;
const VT_UI2: u16 = 18;
const VT_UI4: u16 = 19;

const E_ACCESS_DENIED: i32 = 0x8007_0005_u32.cast_signed();
const WBEM_ACCESS_DENIED: i32 = 0x8004_1003_u32.cast_signed();
const WBEM_NOT_FOUND: i32 = 0x8004_1002_u32.cast_signed();
const WBEM_INVALID_NAMESPACE: i32 = 0x8004_100E_u32.cast_signed();
const WBEM_INVALID_CLASS: i32 = 0x8004_1010_u32.cast_signed();

/// Whether WMI reports a property without a value.
pub(crate) const fn is_unset(vt: u16) -> bool {
    matches!(vt, VT_EMPTY | VT_NULL)
}

/// Decode an unsigned CIM integer from the variant type and the first 32 bits of its union.
///
/// WMI carries `uint8` as `VT_UI1` and `uint16` and `uint32` as `VT_I4`, so the
/// `VT_I4` bits are reinterpreted rather than range checked.
pub(crate) fn unsigned(vt: u16, raw: u32) -> Observation<u32> {
    match vt {
        VT_EMPTY | VT_NULL => Observation::Missing,
        VT_UI1 => Observation::Present(raw & 0xff),
        VT_UI2 => Observation::Present(raw & 0xffff),
        VT_I2 => u16::try_from(raw & 0xffff)
            .ok()
            .filter(|value| i16::try_from(*value).is_ok())
            .map_or(Observation::Unparsed, |value| {
                Observation::Present(u32::from(value))
            }),
        VT_I4 | VT_UI4 => Observation::Present(raw),
        _ => Observation::Unparsed,
    }
}

/// Classify a COM or WMI failure by its `HRESULT`, never by message text.
pub(crate) const fn error_state<T>(hresult: i32) -> Observation<T> {
    match hresult {
        E_ACCESS_DENIED | WBEM_ACCESS_DENIED => Observation::AccessDenied,
        WBEM_NOT_FOUND | WBEM_INVALID_NAMESPACE | WBEM_INVALID_CLASS => Observation::Missing,
        _ => Observation::Unparsed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wmi_integers_keep_their_unsigned_value() {
        assert_eq!(unsigned(VT_I4, 1), Observation::Present(1));
        assert_eq!(unsigned(VT_I4, u32::MAX), Observation::Present(u32::MAX));
        assert_eq!(unsigned(VT_UI1, 0xdead_be01), Observation::Present(1));
        assert_eq!(unsigned(VT_I2, 2), Observation::Present(2));
        assert_eq!(unsigned(VT_I2, 0xffff), Observation::Unparsed);
        assert_eq!(unsigned(VT_NULL, 0), Observation::Missing);
        assert_eq!(unsigned(8, 0), Observation::Unparsed);
        assert!(is_unset(VT_EMPTY) && is_unset(VT_NULL) && !is_unset(VT_I4));
    }

    #[test]
    fn provider_failures_are_classified_by_code() {
        for code in [E_ACCESS_DENIED, WBEM_ACCESS_DENIED] {
            assert_eq!(error_state::<bool>(code), Observation::AccessDenied);
        }
        assert_eq!(
            error_state::<bool>(WBEM_INVALID_NAMESPACE),
            Observation::Missing
        );
        assert_eq!(error_state::<bool>(-1), Observation::Unparsed);
    }
}
