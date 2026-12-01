//! The record layer: `[u64 counter][ciphertext][16-byte tag]`,
//! ChaCha20-Poly1305 with nonce `stream id (u32) || counter (u64)`.
//!
//! Each stream and direction has its own key chain. Key generation
//! `g` covers counters `g * 2^24 .. (g + 1) * 2^24`; the next
//! generation's key is derived from the current one, which is then
//! zeroed. A sealer that has used one key for an hour jumps its
//! counter to the next generation's first value, so the receiver
//! learns of every key change from the counter alone.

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
/// How long a sealer uses one key before moving to the next.
pub const MAX_RECORD_AGE: Duration = Duration::from_secs(3600);

const GENERATION_SHIFT: u32 = 24;

struct KeyChain {
    stream: u32,
    generation: u64,
    key: Secret32,
    aead: ChaCha20Poly1305,
}

impl KeyChain {
    fn new(direction: &Secret32, stream: u32) -> Self {
        let key = expand32(direction.expose(), b"stream", &stream.to_be_bytes());
        let aead = ChaCha20Poly1305::new(key.expose()).expect("32-byte key");
        Self {
            stream,
            generation: 0,
            key,
            aead,
        }
    }

    fn next_key(&self) -> Secret32 {
        expand32(self.key.expose(), b"rekey", &[])
    }

    fn install(&mut self, key: Secret32, aead: ChaCha20Poly1305) {
        // the old key bytes are zeroed when `key` is replaced
        self.key = key;
        self.aead = aead;
        self.generation += 1;
    }

    fn nonce(&self, counter: u64) -> [u8; 12] {
        let mut n = [0u8; 12];
        n[..4].copy_from_slice(&self.stream.to_be_bytes());
        n[4..].copy_from_slice(&counter.to_be_bytes());
        n
    }
}

/// Seals the records one end sends on one stream.
pub struct RecordSealer {
    chain: KeyChain,
    next: u64,
    key_since: Option<Instant>,
}

impl RecordSealer {
    pub(crate) fn new(direction: &Secret32, stream: u32) -> Self {
        Self {
            chain: KeyChain::new(direction, stream),
            next: 0,
            key_since: None,
        }
    }

    /// Seal `plaintext` as one record appended to `out`.
    ///
    /// # Errors
    /// [`E2eError::Exhausted`] when the counter space is used up.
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
        let since = *self.key_since.get_or_insert(now);
        if now.saturating_duration_since(since) >= MAX_RECORD_AGE
            && self.next >> GENERATION_SHIFT == self.chain.generation
        {
            self.next = (self.chain.generation + 1)
                .checked_mul(RECORDS_PER_KEY)
                .ok_or(E2eError::Exhausted)?;
        }
        if self.next == u64::MAX {
            return Err(E2eError::Exhausted);
        }
        while self.next >> GENERATION_SHIFT != self.chain.generation {
            let key = self.chain.next_key();
            let aead = ChaCha20Poly1305::new(key.expose()).expect("32-byte key");
            self.chain.install(key, aead);
            self.key_since = Some(now);
        }
        let counter = self.next;
        self.next += 1;
        let header = counter.to_be_bytes();
        let start = out.len();
        out.extend_from_slice(&header);
        out.extend_from_slice(plaintext);
        out.extend_from_slice(&[0u8; 16]);
        self.chain
            .aead
            .seal_in_place(
                &self.chain.nonce(counter),
                &header,
                &mut out[start + 8..],
                plaintext.len(),
            )
            .map_err(|_| E2eError::Internal)?;
        Ok(())
    }

    /// The key generation the next record will use.
    pub fn generation(&self) -> u64 {
        self.next >> GENERATION_SHIFT
    }
}

/// Opens the records the peer sends on one stream. Counters must
/// strictly increase; a replayed or reordered record is refused.
pub struct RecordOpener {
    chain: KeyChain,
    last: Option<u64>,
}

impl RecordOpener {
    pub(crate) fn new(direction: &Secret32, stream: u32) -> Self {
        Self {
            chain: KeyChain::new(direction, stream),
            last: None,
        }
    }

    /// Authenticate and decrypt one whole record in place, returning
    /// the plaintext slice of `record`.
    ///
    /// # Errors
    /// [`E2eError::Malformed`] for a record shorter than its overhead,
    /// [`E2eError::Replay`] for a counter that does not increase or
    /// skips a key generation, [`E2eError::BadRecord`] when
    /// authentication fails. A refused record changes no state; the caller
    /// treats it as the end of the stream, since the sender has spent its
    /// counter and a later record may skip a key generation.
    pub fn open<'a>(&mut self, record: &'a mut [u8]) -> Result<&'a [u8], E2eError> {
        if record.len() < RECORD_OVERHEAD {
            return Err(E2eError::Malformed);
        }
        let mut header = [0u8; RECORD_HEADER_LEN];
        header.copy_from_slice(&record[..RECORD_HEADER_LEN]);
        let counter = u64::from_be_bytes(header);
        if self.last.is_some_and(|l| counter <= l) {
            return Err(E2eError::Replay);
        }
        let generation = counter >> GENERATION_SHIFT;
        let nonce = self.chain.nonce(counter);
        let body = &mut record[RECORD_HEADER_LEN..];
        let n = if generation == self.chain.generation {
            self.chain.aead.open_in_place(&nonce, &header, body)
        } else if generation == self.chain.generation + 1 {
            let key = self.chain.next_key();
            let aead = ChaCha20Poly1305::new(key.expose()).expect("32-byte key");
            let n = aead.open_in_place(&nonce, &header, body);
            if n.is_ok() {
                self.chain.install(key, aead);
            }
            n
        } else {
            return Err(E2eError::Replay);
        }
        .map_err(|_| E2eError::BadRecord)?;
        self.last = Some(counter);
        Ok(&record[RECORD_HEADER_LEN..RECORD_HEADER_LEN + n])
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
