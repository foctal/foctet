//! Aggregate central-side measurements. Values, addresses and IDs are never retained.
use crate::backend::Operation;
use std::time::Duration;

/// Successful GATT operations from queue submission through backend completion.
/// Includes local dispatch time. This is not a radio connection interval.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct OperationStats {
    pub count: u64,
    pub total: Duration,
    pub max: Duration,
}

impl OperationStats {
    pub fn mean(&self) -> Option<Duration> {
        self.total.checked_div(u32::try_from(self.count).ok()?)
    }

    fn record(&mut self, elapsed: Duration) {
        self.count = self.count.saturating_add(1);
        self.total = self.total.saturating_add(elapsed);
        self.max = self.max.max(elapsed);
    }
}

/// Cumulative operations on one central connection, including the handshake.
/// Each successful operation belongs to exactly one category.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct GattStats {
    /// OPEN write and ACCEPT read.
    pub setup: OperationStats,
    pub data_writes: OperationStats,
    pub data_reads: OperationStats,
    pub advance_writes: OperationStats,
    pub empty_reads: OperationStats,
    pub busy_reads: OperationStats,
}

impl GattStats {
    pub(crate) fn record(&mut self, operation: &Operation, response: &[u8], elapsed: Duration) {
        let bucket = match operation {
            Operation::Write(v) => match v.first() {
                Some(0x10) => &mut self.setup,
                Some(0x12) => &mut self.data_writes,
                Some(0x13) => &mut self.advance_writes,
                _ => return,
            },
            Operation::Read => match response {
                [0x11, ..] => &mut self.setup,
                [0x12, ..] => &mut self.data_reads,
                [crate::profile::EMPTY] => &mut self.empty_reads,
                [crate::profile::BUSY] => &mut self.busy_reads,
                _ => return,
            },
        };
        bucket.record(elapsed);
    }
}
