//! Time limits the command line and the elevated worker must agree on.

use std::time::{Duration, Instant};

/// Time the worker may use past its session deadline to deliver a finished result, and the
/// command line waits for it.
pub const RESULT_DELIVERY_GRACE: Duration = Duration::from_secs(10);

/// Time after which the command line ends the elevated worker, even in the middle of a change.
/// It starts with the worker, so the operator's decision counts towards it.
pub const WORKER_LIFETIME: Duration = Duration::from_mins(2);

/// Least time an approved plan needs to begin.
const LEAST_SESSION: Duration = Duration::from_secs(30);

/// Until when a worker started at `started` may change the host, so that it still delivers its
/// result before it is ended. `None` when the approval came too late to begin.
#[must_use]
pub fn worker_session_end(started: Instant, approved: Instant) -> Option<Instant> {
    // The second grace period covers the clocks: the worker starts just before it is timed.
    let end = started + WORKER_LIFETIME.saturating_sub(RESULT_DELIVERY_GRACE * 2);
    (approved + LEAST_SESSION <= end).then_some(end)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_session_ends_before_the_worker_is_ended() {
        let started = Instant::now();
        let at = |seconds| started + Duration::from_secs(seconds);
        for approved in [0, 70] {
            let end = worker_session_end(started, at(approved)).expect("enough time");
            assert!(end + RESULT_DELIVERY_GRACE < started + WORKER_LIFETIME);
        }
        assert_eq!(worker_session_end(started, at(71)), None);
        assert_eq!(worker_session_end(started, at(600)), None);
    }
}
