//! Which stream ids of the receiving direction were handed an opener.
//!
//! Over QUIC the streams of two concurrent calls arrive independently,
//! so stream N+1's first record can come before stream N's. Like
//! QUIC's own stream limits, the receiver keeps the highest id it
//! opened plus a fixed window of the ids just below it.

use super::E2eError;
use alloc::boxed::Box;

/// How many ids, counting the highest, the window remembers.
pub const OPENER_WINDOW: u32 = 1024;

const WORDS: usize = (OPENER_WINDOW / 64) as usize;

/// The highest opened id and, below it, which ids in the window were
/// opened. Ids below the window's low edge are refused whether they
/// were opened or not: once the window slides past an id, it never
/// becomes usable again.
#[derive(Debug, Default)]
pub(crate) struct OpenedIds {
    highest: Option<u32>,
    /// bit `k` is set when id `highest - k` was opened; boxed so the
    /// session, held inside handshake results, stays small
    seen: Box<[u64; WORDS]>,
}

impl OpenedIds {
    /// Mark `id` opened, or refuse it with `StreamInUse` when it was
    /// opened before or lies below the window.
    pub(crate) fn claim(&mut self, id: u32) -> Result<(), E2eError> {
        match self.highest {
            Some(h) if id <= h => {
                let k = h - id;
                if k >= OPENER_WINDOW || self.is_set(k) {
                    return Err(E2eError::StreamInUse);
                }
                self.set(k);
            }
            Some(h) => {
                self.shift(id - h);
                self.highest = Some(id);
                self.set(0);
            }
            None => {
                self.highest = Some(id);
                self.set(0);
            }
        }
        Ok(())
    }

    fn is_set(&self, k: u32) -> bool {
        self.seen[(k / 64) as usize] & (1 << (k % 64)) != 0
    }

    fn set(&mut self, k: u32) {
        self.seen[(k / 64) as usize] |= 1 << (k % 64);
    }

    /// Move every bit `n` places up (the highest id rose by `n`); bits
    /// pushed past the window are dropped.
    fn shift(&mut self, n: u32) {
        if n >= OPENER_WINDOW {
            *self.seen = [0; WORDS];
            return;
        }
        let words = (n / 64) as usize;
        let bits = n % 64;
        for i in (0..WORDS).rev() {
            let mut w = 0;
            if i >= words {
                w = self.seen[i - words] << bits;
                if bits > 0 && i > words {
                    w |= self.seen[i - words - 1] >> (64 - bits);
                }
            }
            self.seen[i] = w;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::collections::BTreeSet;

    /// Reference model: a set of every opened id plus the highest.
    fn model_ok(opened: &BTreeSet<u32>, id: u32) -> bool {
        let Some(&h) = opened.last() else {
            return true;
        };
        !opened.contains(&id) && (id > h || h - id < OPENER_WINDOW)
    }

    #[test]
    fn matches_a_set_of_every_opened_id() {
        let mut ids = OpenedIds::default();
        let mut opened = BTreeSet::new();
        let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut high: u32 = 0;
        for _ in 0..200_000 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            // mostly near the top, sometimes far ahead or far behind
            let id = match x % 16 {
                0 => high.saturating_add((x >> 8) as u32 % 3000),
                1 => high.saturating_sub((x >> 8) as u32 % 3000),
                _ => high
                    .saturating_sub(1100)
                    .saturating_add((x >> 8) as u32 % 1200),
            };
            let want = model_ok(&opened, id);
            assert_eq!(ids.claim(id).is_ok(), want, "id {id} high {high}");
            if want {
                opened.insert(id);
                high = high.max(id);
            }
        }
    }

    #[test]
    fn shifts_by_every_distance() {
        for n in 1..=OPENER_WINDOW + 1 {
            let mut ids = OpenedIds::default();
            ids.claim(1_000_000).unwrap();
            ids.claim(1_000_000 + n).unwrap();
            let ones: u32 = ids.seen.iter().map(|w| w.count_ones()).sum();
            if n < OPENER_WINDOW {
                assert!(ids.is_set(n), "n {n}");
                assert_eq!(ones, 2, "n {n}");
            } else {
                assert_eq!(ones, 1, "n {n}");
            }
            assert_eq!(ids.claim(1_000_000), Err(E2eError::StreamInUse));
        }
    }
}
