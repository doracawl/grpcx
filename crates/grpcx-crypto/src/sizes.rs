//! MEM tier: public-type size_of asserts + report.

use crate::{
    Aes128Gcm, ChaCha20Poly1305, ClientHandshake, EcdsaP256, Ed25519, Hkdf, Hmac, P256, P384,
    RsaPkcs1, RsaPss, ServerHandshake, Sha256, Sha384, Sha512, TlsConfig, TlsConnection, X25519,
};
use core::mem::size_of;

// Shim / unit / one-pointer types — all zero-cost over their
// ring backing where applicable.
const _: () = assert!(size_of::<Sha256>() == size_of::<ring::digest::Context>());
const _: () = assert!(size_of::<Sha384>() == size_of::<ring::digest::Context>());
const _: () = assert!(size_of::<Sha512>() == size_of::<ring::digest::Context>());
const _: () = assert!(size_of::<Ed25519>() == 0);
const _: () = assert!(size_of::<EcdsaP256>() == 0);
const _: () = assert!(size_of::<RsaPkcs1>() == 0);
const _: () = assert!(size_of::<RsaPss>() == 0);

#[test]
fn report_internal_sizes() {
    // Captured at v0.6; mirrors grpcx-rt's pattern. Numbers are
    // platform-dependent for std-backed inner state; recorded
    // in BUDGETS.md, not const-asserted.
    std::eprintln!("size_of::<Sha256>()           = {}", size_of::<Sha256>());
    std::eprintln!("size_of::<Sha384>()           = {}", size_of::<Sha384>());
    std::eprintln!("size_of::<Sha512>()           = {}", size_of::<Sha512>());
    std::eprintln!(
        "size_of::<Hmac<Sha256>>()     = {}",
        size_of::<Hmac<Sha256>>()
    );
    std::eprintln!(
        "size_of::<Hkdf<Sha256>>()     = {}",
        size_of::<Hkdf<Sha256>>()
    );
    std::eprintln!("size_of::<Aes128Gcm>()        = {}", size_of::<Aes128Gcm>());
    std::eprintln!(
        "size_of::<ChaCha20Poly1305>() = {}",
        size_of::<ChaCha20Poly1305>()
    );
    std::eprintln!("size_of::<X25519>()           = {}", size_of::<X25519>());
    std::eprintln!("size_of::<P256>()             = {}", size_of::<P256>());
    std::eprintln!("size_of::<P384>()             = {}", size_of::<P384>());
    std::eprintln!("size_of::<TlsConfig>()        = {}", size_of::<TlsConfig>());
    std::eprintln!(
        "size_of::<ClientHandshake>()  = {}",
        size_of::<ClientHandshake>()
    );
    std::eprintln!(
        "size_of::<ServerHandshake>()  = {}",
        size_of::<ServerHandshake>()
    );
    std::eprintln!(
        "size_of::<TlsConnection>()    = {}",
        size_of::<TlsConnection>()
    );
}
