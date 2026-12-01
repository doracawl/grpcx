//! Fuzz the end-to-end channel's handshake parsing and state machine;
//! the driver documents the input script.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    grpcx_crypto::__fuzz_helpers::drive_e2e_handshake(data);
});
