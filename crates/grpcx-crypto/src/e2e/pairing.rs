//! The responder's one open pairing offer.

use crate::secret::Secret32;
use core::sync::atomic::{AtomicBool, Ordering};

/// A pairing key that pairs at most one device. The first pairing
/// handshake to pass every check closes the offer; later ones, and
/// ones already in flight, are then refused with
/// [`super::E2eError::Mode`]. A failed attempt leaves it open.
#[derive(Debug)]
pub struct PairingOffer {
    key: Secret32,
    used: AtomicBool,
}

impl PairingOffer {
    /// Open an offer for `key`, the pairing key from the pairing code.
    pub fn new(key: Secret32) -> Self {
        Self {
            key,
            used: AtomicBool::new(false),
        }
    }

    /// Whether a device has paired with this offer.
    pub fn is_used(&self) -> bool {
        self.used.load(Ordering::Acquire)
    }

    /// The key while the offer is open.
    pub(crate) fn key(&self) -> Option<&Secret32> {
        (!self.is_used()).then_some(&self.key)
    }

    /// Close the offer; false when another handshake closed it first.
    pub(crate) fn close(&self) -> bool {
        !self.used.swap(true, Ordering::AcqRel)
    }
}
