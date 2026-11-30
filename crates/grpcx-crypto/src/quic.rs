use super::{Hash, Hkdf, HkdfError, Hmac, Sha256};
use alloc::vec::Vec;

/// QUIC v1 initial salt — RFC 9001 §5.2. 20 bytes, constant.
pub const INITIAL_SALT_V1: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];

/// Derived key material for one QUIC encryption level — packet
/// key, IV, header-protection key. All three lengths depend on
/// the negotiated AEAD suite.
pub struct PacketKeys {
    /// Symmetric AEAD key.
    pub key: Vec<u8>,
    /// Per-packet nonce base (XORed with packet number).
    pub iv: Vec<u8>,
    /// Header-protection mask key.
    pub hp: Vec<u8>,
}

/// QUIC initial secret per RFC 9001 §5.2: `HKDF-Extract(initial_salt_v1, client_dst_connection_id)`.
/// Returns the 32-byte SHA-256 PRK bytes — the caller derives
/// `{client,server}_initial_secret` from this PRK via
/// HKDF-Expand-Label with labels `"client in"` / `"server in"`,
/// e.g. via [`super::Hkdf::from_prk`].
pub fn initial_secret(connection_id: &[u8]) -> Vec<u8> {
    // HKDF-Extract = HMAC(salt, ikm). Emit the raw HMAC output
    // (32 bytes for SHA-256) so the caller sees the same PRK
    // bytes RFC 9001 § Appendix A.1 quotes.
    let mut hmac = Hmac::<Sha256>::new(&INITIAL_SALT_V1);
    hmac.update(connection_id);
    let mut out = alloc::vec![0u8; <Sha256 as Hash>::OUTPUT_LEN];
    hmac.sign(&mut out);
    out
}

/// Derive the header-protection key from a traffic secret —
/// `HKDF-Expand-Label(traffic_secret, "quic hp", "", key_len)`.
/// The traffic secret is used directly as the PRK (it is already
/// an HKDF output; not re-extracted).
pub fn hp_secret(traffic_secret: &[u8], key_len: usize) -> Result<Vec<u8>, HkdfError> {
    let hkdf = Hkdf::<Sha256>::from_prk(traffic_secret);
    let mut out = alloc::vec![0u8; key_len];
    hkdf.expand_label(b"quic hp", &[], &mut out)?;
    Ok(out)
}

/// Derive packet key + IV + header-protection key from a traffic
/// secret per the chosen AEAD suite. Three HKDF-Expand-Label
/// calls with labels `"quic key"`, `"quic iv"`, `"quic hp"` and
/// empty contexts (RFC 9001 §5.1). The traffic secret is used
/// directly as the PRK (already an HKDF output; not re-extracted).
pub fn key_iv_hp(
    traffic_secret: &[u8],
    key_len: usize,
    iv_len: usize,
    hp_len: usize,
) -> Result<PacketKeys, HkdfError> {
    let hkdf = Hkdf::<Sha256>::from_prk(traffic_secret);
    let mut key = alloc::vec![0u8; key_len];
    let mut iv = alloc::vec![0u8; iv_len];
    let mut hp = alloc::vec![0u8; hp_len];
    hkdf.expand_label(b"quic key", &[], &mut key)?;
    hkdf.expand_label(b"quic iv", &[], &mut iv)?;
    hkdf.expand_label(b"quic hp", &[], &mut hp)?;
    Ok(PacketKeys { key, iv, hp })
}

/// QUIC header-protection suite per RFC 9001 §5.4. Maps to the
/// AEAD cipher suite negotiated for the encryption level.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HpSuite {
    /// AES-128-ECB on the 16-byte sample (paired with AES-128-GCM).
    Aes128,
    /// AES-256-ECB on the 16-byte sample (paired with AES-256-GCM).
    Aes256,
    /// ChaCha20-block on the 16-byte sample (paired with
    /// ChaCha20-Poly1305).
    ChaCha20,
}

/// Failure mode reported by [`header_protect_mask`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HpError {
    /// Bad HP key length or implementation-internal failure.
    BadKey,
}

/// Compute the 5-byte header-protection mask for one QUIC
/// packet, per RFC 9001 §5.4. The caller XORs `mask[0]` (low
/// 4 bits for long header, low 5 bits for short header) into
/// the packet's first byte, and `mask[1..1+pn_len]` into the
/// packet number bytes.
///
/// `hp_key` is the HP key derived via
/// [`key_iv_hp`]'s `hp` field. `sample` is the 16 bytes of
/// (encrypted) packet starting at `pn_offset + 4`.
pub fn header_protect_mask(
    suite: HpSuite,
    hp_key: &[u8],
    sample: &[u8; 16],
) -> Result<[u8; 5], HpError> {
    use ring::aead::quic;
    let alg = match suite {
        HpSuite::Aes128 => &quic::AES_128,
        HpSuite::Aes256 => &quic::AES_256,
        HpSuite::ChaCha20 => &quic::CHACHA20,
    };
    let key = quic::HeaderProtectionKey::new(alg, hp_key).map_err(|_| HpError::BadKey)?;
    key.new_mask(sample).map_err(|_| HpError::BadKey)
}
