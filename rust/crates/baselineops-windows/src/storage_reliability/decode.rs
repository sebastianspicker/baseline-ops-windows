//! Pure decoding of the values WMI returns for the Storage classes.
//!
//! CIM `uint16` and `uint32` arrive as `VT_I4`, `uint8` as `VT_UI1`, `uint64` as a
//! decimal `VT_BSTR`, and `uint16[]` as an array of `VT_I4`.

use baselineops_capabilities::{Observation, ReliabilityCounters};
use std::collections::BTreeMap;

const HEALTH_HEALTHY: u64 = 0;
const HEALTH_UNKNOWN: u64 = 5;
const OPERATIONAL_OK: i64 = 2;
const WBEM_E_ACCESS_DENIED: i32 = i32::from_ne_bytes(0x8004_1003_u32.to_ne_bytes());
const E_ACCESSDENIED: i32 = i32::from_ne_bytes(0x8007_0005_u32.to_ne_bytes());

/// One property value, already taken out of its `VARIANT`.
pub(super) enum WmiValue {
    Null,
    Signed(i64),
    Unsigned(u64),
    Text(String),
    List(Vec<i64>),
    Other,
}

/// Decode a read, keeping a refused read apart from an unsupported value.
pub(super) fn field<T>(
    read: Result<WmiValue, i32>,
    decode: fn(&WmiValue) -> Observation<T>,
) -> Observation<T> {
    read.map_or_else(failed_read, |value| decode(&value))
}

pub(super) fn failed_read<T>(hresult: i32) -> Observation<T> {
    if matches!(hresult, WBEM_E_ACCESS_DENIED | E_ACCESSDENIED) {
        Observation::AccessDenied
    } else {
        Observation::Unparsed
    }
}

pub(super) fn unsigned(value: &WmiValue) -> Observation<u64> {
    let number = match value {
        WmiValue::Null => return Observation::Missing,
        WmiValue::Unsigned(number) => Some(*number),
        WmiValue::Signed(number) => u64::try_from(*number).ok(),
        WmiValue::Text(text) => text.parse().ok(),
        WmiValue::List(_) | WmiValue::Other => None,
    };
    number.map_or(Observation::Unparsed, Observation::Present)
}

/// Windows counts uncorrected read and write errors apart. One known count already proves
/// errors; without errors both must be known.
pub(super) fn sum(read: Observation<u64>, write: Observation<u64>) -> Observation<u64> {
    match (read, write) {
        (Observation::Present(read), Observation::Present(write)) => {
            Observation::Present(read.saturating_add(write))
        }
        (Observation::Present(known), _) | (_, Observation::Present(known)) if known > 0 => {
            Observation::Present(known)
        }
        (Observation::Present(_), unknown) | (unknown, _) => unknown,
    }
}

/// `MSFT_PhysicalDisk.HealthStatus`: 0 healthy, 1 warning, 2 unhealthy, 5 unknown.
pub(super) fn health(value: &WmiValue) -> Observation<bool> {
    match unsigned(value) {
        Observation::Present(HEALTH_UNKNOWN) => Observation::Unparsed,
        Observation::Present(status) => Observation::Present(status == HEALTH_HEALTHY),
        Observation::Missing => Observation::Missing,
        _ => Observation::Unparsed,
    }
}

/// `OperationalStatus` is a list; the disk is in order only if every entry is OK.
pub(super) fn operational(value: &WmiValue) -> Observation<bool> {
    match value {
        WmiValue::List(states) if !states.is_empty() => {
            Observation::Present(states.iter().all(|state| *state == OPERATIONAL_OK))
        }
        WmiValue::Null => Observation::Missing,
        _ => Observation::Unparsed,
    }
}

pub(super) fn temperature(value: &WmiValue) -> Observation<u16> {
    match unsigned(value) {
        Observation::Present(celsius) => {
            u16::try_from(celsius).map_or(Observation::Unparsed, Observation::Present)
        }
        Observation::Missing => Observation::Missing,
        _ => Observation::Unparsed,
    }
}

/// `Wear` is the percentage used, so 0 is a new disk; values above 100 leave nothing.
pub(super) fn wear_remaining(value: &WmiValue) -> Observation<u8> {
    match unsigned(value) {
        Observation::Present(used) => u8::try_from(100_u64.saturating_sub(used))
            .map_or(Observation::Unparsed, Observation::Present),
        Observation::Missing => Observation::Missing,
        _ => Observation::Unparsed,
    }
}

/// A refused counter query says why for each disk instead of hiding its health.
pub(super) fn reliability_of(
    id: &str,
    counters: &Result<BTreeMap<String, ReliabilityCounters>, i32>,
) -> Observation<ReliabilityCounters> {
    match counters {
        Ok(counters) => counters
            .get(id)
            .cloned()
            .map_or(Observation::Missing, Observation::Present),
        Err(hresult) => failed_read(*hresult),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_decode_from_every_representation_wmi_uses() {
        for value in [
            WmiValue::Signed(42),
            WmiValue::Unsigned(42),
            WmiValue::Text("42".into()),
        ] {
            assert_eq!(unsigned(&value), Observation::Present(42));
        }
        assert_eq!(
            unsigned(&WmiValue::Text(u64::MAX.to_string())),
            Observation::Present(u64::MAX)
        );
        assert_eq!(unsigned(&WmiValue::Null), Observation::Missing);
        for value in [
            WmiValue::Signed(-1),
            WmiValue::Text("n/a".into()),
            WmiValue::Other,
        ] {
            assert_eq!(unsigned(&value), Observation::Unparsed);
        }
    }

    #[test]
    fn uncorrected_errors_are_the_sum_of_reads_and_writes() {
        use Observation::{Missing, Present};
        assert_eq!(sum(Present(2), Present(3)), Present(5));
        assert_eq!(sum(Present(0), Present(0)), Present(0));
        assert_eq!(sum(Present(4), Missing), Present(4));
        assert_eq!(sum(Missing, Present(4)), Present(4));
        assert_eq!(sum(Present(0), Missing), Missing);
        assert_eq!(
            sum(Observation::AccessDenied, Present(0)),
            Observation::AccessDenied
        );
    }

    #[test]
    fn only_health_status_zero_is_healthy() {
        for (status, expected) in [
            (0, Observation::Present(true)),
            (1, Observation::Present(false)),
            (2, Observation::Present(false)),
            (5, Observation::Unparsed),
        ] {
            assert_eq!(health(&WmiValue::Signed(status)), expected);
        }
    }

    #[test]
    fn every_operational_status_entry_must_be_ok() {
        assert_eq!(
            operational(&WmiValue::List(vec![2])),
            Observation::Present(true)
        );
        assert_eq!(
            operational(&WmiValue::List(vec![2, 5])),
            Observation::Present(false)
        );
        assert_eq!(
            operational(&WmiValue::List(Vec::new())),
            Observation::Unparsed
        );
    }

    #[test]
    fn wear_is_turned_into_the_share_that_remains() {
        for (used, remaining) in [(0, 100), (95, 5), (255, 0)] {
            assert_eq!(
                wear_remaining(&WmiValue::Unsigned(used)),
                Observation::Present(remaining)
            );
        }
    }

    #[test]
    fn a_refused_counter_query_is_reported_per_disk() {
        assert_eq!(
            reliability_of("0", &Err(WBEM_E_ACCESS_DENIED)),
            Observation::AccessDenied
        );
        assert_eq!(
            reliability_of("0", &Ok(BTreeMap::new())),
            Observation::Missing
        );
        assert_eq!(
            field(Err(E_ACCESSDENIED), temperature),
            Observation::AccessDenied
        );
    }
}
