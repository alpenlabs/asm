use arbitrary::Arbitrary;
use serde::{Deserialize, Serialize};

/// Number of timestamps kept for computing the median block time.
///
/// The SSZ schema (`ssz/header_verification.ssz`) redeclares this value; a
/// compile-time check under the `ssz` feature keeps the two in sync.
pub const TIMESTAMPS_FOR_MEDIAN: usize = 11;

/// The middle index for selecting the median timestamp.
/// Since TIMESTAMPS_FOR_MEDIAN is odd, the median is the element at index 5 (the 6th element)
/// after the timestamps are sorted.
const MEDIAN_TIMESTAMP_INDEX: usize = TIMESTAMPS_FOR_MEDIAN / 2;

/// A ring buffer that stores exactly `TIMESTAMPS_FOR_MEDIAN` timestamps.
/// When inserting a new timestamp, the oldest timestamp is overwritten and the head pointer
/// is advanced in a circular manner.
///
/// The median is computed using all timestamps in the buffer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Arbitrary)]
pub struct TimestampStore {
    /// The array that holds exactly `TIMESTAMPS_FOR_MEDIAN` timestamps.
    buffer: [u32; TIMESTAMPS_FOR_MEDIAN],
    /// The index in the buffer where the next timestamp will be inserted.
    head: usize,
}

impl Default for TimestampStore {
    fn default() -> Self {
        Self {
            buffer: [0; TIMESTAMPS_FOR_MEDIAN],
            head: 0,
        }
    }
}

impl TimestampStore {
    /// Creates a new `TimestampStore` initialized with the given timestamps.
    /// The `initial_timestamps` array fills the buffer, and the `head` is set to 0,
    /// meaning that the next inserted timestamp will overwrite the first element.
    pub fn new(initial_timestamps: [u32; TIMESTAMPS_FOR_MEDIAN]) -> Self {
        Self {
            buffer: initial_timestamps,
            head: 0,
        }
    }

    /// Splits the ring buffer into its raw contents.
    pub fn into_parts(self) -> ([u32; TIMESTAMPS_FOR_MEDIAN], usize) {
        (self.buffer, self.head)
    }

    /// Reconstructs the ring buffer from its raw contents.
    pub fn from_parts(buffer: [u32; TIMESTAMPS_FOR_MEDIAN], head: usize) -> Self {
        assert!(
            head < TIMESTAMPS_FOR_MEDIAN,
            "timestamp store head must be within buffer bounds"
        );

        Self { buffer, head }
    }

    /// Inserts a new timestamp into the buffer, overwriting the oldest timestamp.
    /// After insertion, the `head` is advanced in a circular manner.
    pub fn insert(&mut self, timestamp: u32) {
        self.buffer[self.head] = timestamp;
        self.head = (self.head + 1) % TIMESTAMPS_FOR_MEDIAN;
    }

    /// Computes and returns the median timestamp from all timestamps in the buffer.
    ///
    /// The median is calculated by taking a copy of all timestamps, sorting them,
    /// and selecting the element at the middle index `MEDIAN_TIMESTAMP_INDEX`.
    pub fn median(&self) -> u32 {
        let mut timestamps = self.buffer;
        timestamps.sort_unstable();
        timestamps[MEDIAN_TIMESTAMP_INDEX]
    }
}

#[cfg(test)]
mod tests {
    use proptest::{collection::vec, prelude::*};

    use super::*;

    proptest! {
        /// The store must agree with a plain list that is cut to its last 11 entries.
        #[test]
        fn median_is_the_middle_of_the_last_eleven(
            initial in any::<[u32; TIMESTAMPS_FOR_MEDIAN]>(),
            inserted in vec(any::<u32>(), 0..40),
        ) {
            let mut store = TimestampStore::new(initial);
            let mut all = initial.to_vec();
            for timestamp in inserted {
                store.insert(timestamp);
                all.push(timestamp);

                let mut window = all[all.len() - TIMESTAMPS_FOR_MEDIAN..].to_vec();
                window.sort_unstable();
                prop_assert_eq!(store.median(), window[5]);
            }
        }
    }

    #[test]
    fn test_median_with_unsorted_values() {
        // Test non-incrementing values to verify the median calculation works with unsorted input
        // Use a known sequence to test predictable behavior
        let test_timestamps = [10, 5, 15, 3, 8, 12, 7, 9, 4, 6, 11];
        let mut timestamps = TimestampStore::new(test_timestamps);

        // Should be 8 (sorted: [3,4,5,6,7,8,9,10,11,12,15])
        let initial_median = timestamps.median();
        assert_eq!(initial_median, 8);

        // Insert values that should change the median in a predictable way
        timestamps.insert(1); // Replaces 10, sorted becomes [1,3,4,5,6,7,8,9,11,12,15], median = 7
        assert_eq!(timestamps.median(), 7);

        timestamps.insert(20); // Replaces 5, sorted becomes [1,3,4,6,7,8,9,11,12,15,20], median = 8
        assert_eq!(timestamps.median(), 8);

        timestamps.insert(2); // Replaces 15, sorted becomes [1,2,3,4,6,7,8,9,11,12,20], median = 7
        assert_eq!(timestamps.median(), 7);
    }
}
