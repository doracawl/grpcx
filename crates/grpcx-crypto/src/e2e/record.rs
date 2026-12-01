//! The record layer: `[u64 counter][ciphertext][16-byte tag]`,
//! ChaCha20-Poly1305 with nonce `stream id (u32) || counter (u64)` and
//! associated data `counter || previous counter`.
//!
//! Each stream and direction has its own key chain. Key generation
//! `g` covers counters `g * 2^24 .. (g + 1) * 2^24`; the next
//! generation's key is derived from the current one, which is then
//! zeroed. A key that has sealed for an hour is retired: the next
//! record jumps to the next generation's first counter, so the
//! receiver learns of every key change from the counter alone.
//!
//! Binding the previous counter into each record makes a dropped
//! record fail the next one's authentication. The counter `u64::MAX`
//! is reserved for the authenticated end-of-stream record, sealed
//! under a per-stream end key so it opens in any generation.

use super::E2eError;
use super::schedule::expand32;
use crate::secret::Secret32;
use crate::{Aead, ChaCha20Poly1305};
use alloc::vec::Vec;
use std::time::{Duration, Instant};

/// Bytes before the ciphertext: the big-endian counter.
pub const RECORD_HEADER_LEN: usize = 8;
/// Bytes a record adds to its plaintext.
pub const RECORD_OVERHEAD: usize = RECORD_HEADER_LEN + 16;
/// Records sealed under one key before the next is derived.
pub const RECORDS_PER_KEY: u64 = 1 << 24;
/// How long a sealer uses one key before moving to the next. Measured
/// on [`Instant`], which stops while the machine sleeps; pass a clock
/// that counts sleep to the `*_at` calls if one is at hand.
pub const MAX_RECORD_AGE: Duration = Duration::from_secs(3600);
/// How much longer than [`MAX_RECORD_AGE`] an opener keeps a key the
/// peer has gone quiet on, to allow for records still in flight.
pub const OPENER_KEY_GRACE: Duration = Duration::from_secs(600);

const GENERATION_SHIFT: u32 = 24;
/// The counter of the end-of-stream record.
const END_COUNTER: u64 = u64::MAX;
/// The previous counter bound into a stream's first record.
const NO_PREVIOUS: u64 = u64::MAX;

struct KeyChain {
    stream: u32,
    generation: u64,
    key: Secret32,
    aead: ChaCha20Poly1305,
    end: ChaCha20Poly1305,
}

impl KeyChain {
    fn new(direction: &Secret32, stream: u32) -> Self {
        let ctx = stream.to_be_bytes();
        let key = expand32(direction.expose(), b"stream", &ctx);
        let aead = ChaCha20Poly1305::new(key.expose()).expect("32-byte key");
        let end_key = expand32(direction.expose(), b"stream end", &ctx);
        let end = ChaCha20Poly1305::new(end_key.expose()).expect("32-byte key");
        Self {
            stream,
            generation: 0,
            key,
            aead,
            end,
        }
    }

    /// Replace the key with the next generation's; the old key bytes
    /// are zeroed when the `Secret32` is replaced.
    fn advance(&mut self) {
        let key = expand32(self.key.expose(), b"rekey", &[]);
        self.aead = ChaCha20Poly1305::new(key.expose()).expect("32-byte key");
        self.key = key;
        self.generation += 1;
    }

    fn nonce(&self, counter: u64) -> [u8; 12] {
        let mut n = [0u8; 12];
        n[..4].copy_from_slice(&self.stream.to_be_bytes());
        n[4..].copy_from_slice(&counter.to_be_bytes());
        n
    }
}

fn aad(counter: u64, prev: u64) -> [u8; 16] {
    let mut a = [0u8; 16];
    a[..8].copy_from_slice(&counter.to_be_bytes());
    a[8..].copy_from_slice(&prev.to_be_bytes());
    a
}

/// Seals the records one end sends on one stream.
pub struct RecordSealer {
    chain: KeyChain,
    next: u64,
    prev: u64,
    /// When the current key sealed its first record.
    key_since: Option<Instant>,
    ended: bool,
}

impl RecordSealer {
    pub(crate) fn new(direction: &Secret32, stream: u32) -> Self {
        Self {
            chain: KeyChain::new(direction, stream),
            next: 0,
            prev: NO_PREVIOUS,
            key_since: None,
            ended: false,
        }
    }

    /// Seal `plaintext` as one record appended to `out`.
    ///
    /// # Errors
    /// [`E2eError::Exhausted`] when the counter space is used up,
    /// [`E2eError::Ended`] after [`Self::seal_end`].
    pub fn seal(&mut self, plaintext: &[u8], out: &mut Vec<u8>) -> Result<(), E2eError> {
        self.seal_at(Instant::now(), plaintext, out)
    }

    /// [`Self::seal`] with the caller's clock reading.
    ///
    /// # Errors
    /// As [`Self::seal`].
    pub fn seal_at(
        &mut self,
        now: Instant,
        plaintext: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), E2eError> {
        if self.ended {
            return Err(E2eError::Ended);
        }
        self.rekey_if_due(now)?;
        if self.next == END_COUNTER {
            return Err(E2eError::Exhausted);
        }
        self.catch_up();
        let counter = self.next;
        seal_one(
            &self.chain.aead,
            &self.chain,
            counter,
            self.prev,
            plaintext,
            out,
        )?;
        self.prev = counter;
        self.next += 1;
        self.key_since.get_or_insert(now);
        // a key that has sealed its last counter is retired at once
        self.catch_up();
        Ok(())
    }

    /// Seal the end-of-stream record (no payload) and close this
    /// sealer. It authenticates the counter of the last data record,
    /// so an opener that has opened it knows no record was cut off.
    ///
    /// # Errors
    /// [`E2eError::Ended`] when the stream has already ended.
    pub fn seal_end(&mut self, out: &mut Vec<u8>) -> Result<(), E2eError> {
        if self.ended {
            return Err(E2eError::Ended);
        }
        seal_one(
            &self.chain.end,
            &self.chain,
            END_COUNTER,
            self.prev,
            &[],
            out,
        )?;
        self.ended = true;
        Ok(())
    }

    /// Retire the current key if it has sealed for an hour: the next
    /// record starts the next generation and the old key is zeroed
    /// now rather than at the next seal. Returns whether it did. Call
    /// it at [`Self::rekey_deadline`] so an idle stream does not keep
    /// a used key; a key that has sealed nothing is never retired, so
    /// the sender is never more than one generation ahead of the
    /// last record it sent.
    ///
    /// # Errors
    /// [`E2eError::Exhausted`] when no next generation exists.
    pub fn rekey_if_due(&mut self, now: Instant) -> Result<bool, E2eError> {
        let Some(since) = self.key_since else {
            return Ok(false);
        };
        if now.saturating_duration_since(since) < MAX_RECORD_AGE {
            return Ok(false);
        }
        self.next = (self.chain.generation + 1)
            .checked_mul(RECORDS_PER_KEY)
            .ok_or(E2eError::Exhausted)?;
        self.catch_up();
        Ok(true)
    }

    /// When [`Self::rekey_if_due`] will next retire a key, if the
    /// current key has sealed anything.
    pub fn rekey_deadline(&self) -> Option<Instant> {
        self.key_since.map(|t| t + MAX_RECORD_AGE)
    }

    /// The key generation the next record will use.
    pub fn generation(&self) -> u64 {
        self.next >> GENERATION_SHIFT
    }

    fn catch_up(&mut self) {
        while self.next >> GENERATION_SHIFT != self.chain.generation {
            self.chain.advance();
            self.key_since = None;
        }
    }
}

fn seal_one(
    aead: &ChaCha20Poly1305,
    chain: &KeyChain,
    counter: u64,
    prev: u64,
    plaintext: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), E2eError> {
    let start = out.len();
    out.extend_from_slice(&counter.to_be_bytes());
    out.extend_from_slice(plaintext);
    out.extend_from_slice(&[0u8; 16]);
    aead.seal_in_place(
        &chain.nonce(counter),
        &aad(counter, prev),
        &mut out[start + RECORD_HEADER_LEN..],
        plaintext.len(),
    )
    .map(|_| ())
    .map_err(|_| E2eError::Internal)
}

/// Opens the records the peer sends on one stream. Each record must
/// follow the last opened one directly: a replayed, reordered or
/// dropped record makes the next one fail.
pub struct RecordOpener {
    chain: KeyChain,
    last: Option<u64>,
    /// When the current key opened its first record.
    key_since: Option<Instant>,
    ended: bool,
}

impl RecordOpener {
    pub(crate) fn new(direction: &Secret32, stream: u32) -> Self {
        Self {
            chain: KeyChain::new(direction, stream),
            last: None,
            key_since: None,
            ended: false,
        }
    }

    /// Authenticate and decrypt one whole record in place, returning
    /// the plaintext slice of `record`. The end-of-stream record opens
    /// to an empty slice and sets [`Self::is_ended`].
    ///
    /// # Errors
    /// [`E2eError::Malformed`] for a record shorter than its overhead,
    /// [`E2eError::Replay`] for a counter that does not increase or
    /// skips a key generation, [`E2eError::BadRecord`] when
    /// authentication fails (including when a record before it was
    /// dropped), [`E2eError::Ended`] after the end-of-stream record. A
    /// refused record changes no state; the caller treats it as the
    /// end of the stream, since records are not retransmitted.
    pub fn open<'a>(&mut self, record: &'a mut [u8]) -> Result<&'a [u8], E2eError> {
        self.open_at(Instant::now(), record)
    }

    /// [`Self::open`] with the caller's clock reading.
    ///
    /// # Errors
    /// As [`Self::open`].
    pub fn open_at<'a>(
        &mut self,
        now: Instant,
        record: &'a mut [u8],
    ) -> Result<&'a [u8], E2eError> {
        if self.ended {
            return Err(E2eError::Ended);
        }
        if record.len() < RECORD_OVERHEAD {
            return Err(E2eError::Malformed);
        }
        let mut header = [0u8; RECORD_HEADER_LEN];
        header.copy_from_slice(&record[..RECORD_HEADER_LEN]);
        let counter = u64::from_be_bytes(header);
        if self.last.is_some_and(|l| counter <= l) {
            return Err(E2eError::Replay);
        }
        let aad = aad(counter, self.last.unwrap_or(NO_PREVIOUS));
        let nonce = self.chain.nonce(counter);
        let body = &mut record[RECORD_HEADER_LEN..];
        let generation = counter >> GENERATION_SHIFT;
        let n = if counter == END_COUNTER {
            let n = self.chain.end.open_in_place(&nonce, &aad, body);
            self.ended = n.is_ok();
            n
        } else if generation == self.chain.generation {
            self.chain.aead.open_in_place(&nonce, &aad, body)
        } else if generation == self.chain.generation + 1 {
            let key = expand32(self.chain.key.expose(), b"rekey", &[]);
            let aead = ChaCha20Poly1305::new(key.expose()).expect("32-byte key");
            let n = aead.open_in_place(&nonce, &aad, body);
            if n.is_ok() {
                self.chain.advance();
                self.key_since = None;
            }
            n
        } else {
            return Err(E2eError::Replay);
        }
        .map_err(|_| E2eError::BadRecord)?;
        self.last = Some(counter);
        self.key_since.get_or_insert(now);
        Ok(&record[RECORD_HEADER_LEN..RECORD_HEADER_LEN + n])
    }

    /// Whether the end-of-stream record has been opened. A transport
    /// that closes before this was not closed by the peer.
    pub fn is_ended(&self) -> bool {
        self.ended
    }

    /// Retire the current key [`MAX_RECORD_AGE`] plus
    /// [`OPENER_KEY_GRACE`] after it opened its first record: the
    /// sealer started using that key no later, so it has moved on to
    /// the next generation by then. Returns whether it did. Call it at
    /// [`Self::rekey_deadline`] so a key is not kept while the peer is
    /// idle. A record sealed under the old key that arrives after the
    /// grace is refused.
    pub fn rekey_if_due(&mut self, now: Instant) -> bool {
        let due = self.rekey_deadline().is_some_and(|d| now >= d);
        if due {
            self.chain.advance();
            self.key_since = None;
        }
        due
    }

    /// When [`Self::rekey_if_due`] will next retire a key, if the
    /// current key has opened anything.
    pub fn rekey_deadline(&self) -> Option<Instant> {
        self.key_since
            .map(|t| t + MAX_RECORD_AGE + OPENER_KEY_GRACE)
    }

    /// The key generation currently installed.
    pub fn generation(&self) -> u64 {
        self.chain.generation
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair() -> (RecordSealer, RecordOpener) {
        let dir = Secret32::from_bytes([7u8; 32]);
        (RecordSealer::new(&dir, 3), RecordOpener::new(&dir, 3))
    }

    #[test]
    fn count_rekey_moves_both_ends_to_the_next_generation() {
        let (mut s, mut o) = pair();
        s.next = RECORDS_PER_KEY - 1;
        let mut a = Vec::new();
        s.seal(b"last of gen 0", &mut a).unwrap();
        let mut b = Vec::new();
        s.seal(b"first of gen 1", &mut b).unwrap();
        assert_eq!(
            u64::from_be_bytes(b[..8].try_into().unwrap()),
            RECORDS_PER_KEY
        );
        assert_eq!(s.chain.generation, 1);
        assert_eq!(o.open(&mut a).unwrap(), b"last of gen 0");
        assert_eq!(o.generation(), 0);
        assert_eq!(o.open(&mut b).unwrap(), b"first of gen 1");
        assert_eq!(o.generation(), 1);
    }

    #[test]
    fn a_skipped_generation_is_refused_without_state_change() {
        let (mut s, mut o) = pair();
        s.next = 3 * RECORDS_PER_KEY;
        let mut r = Vec::new();
        s.seal(b"x", &mut r).unwrap();
        assert_eq!(s.chain.generation, 3);
        assert_eq!(o.open(&mut r), Err(E2eError::Replay));
        assert_eq!(o.generation(), 0);
        assert_eq!(o.last, None);
    }

    #[test]
    fn counter_space_ends_with_exhausted() {
        let (mut s, _) = pair();
        s.next = u64::MAX;
        assert_eq!(s.seal(b"x", &mut Vec::new()), Err(E2eError::Exhausted));
    }

    #[test]
    fn a_forged_next_generation_record_does_not_install_the_key() {
        let (_, mut o) = pair();
        let mut r = vec![0u8; RECORD_OVERHEAD + 4];
        r[..8].copy_from_slice(&RECORDS_PER_KEY.to_be_bytes());
        assert_eq!(o.open(&mut r), Err(E2eError::BadRecord));
        assert_eq!(o.generation(), 0);
    }
}
