//! SETTINGS identifier registry (RFC 9114 §7.2.4, RFC 9204 §5,
//! RFC 9220, RFC 9297) and the conversion to and from
//! [`Settings`].

use crate::{SettingPair, Settings};
use alloc::vec::Vec;

const QPACK_MAX_TABLE_CAPACITY: u64 = 0x01;
const MAX_FIELD_SECTION_SIZE: u64 = 0x06;
const QPACK_BLOCKED_STREAMS: u64 = 0x07;
const ENABLE_CONNECT_PROTOCOL: u64 = 0x08;
const H3_DATAGRAM: u64 = 0x33;

/// WebTransport setting ids, one per draft revision: draft-02
/// `SETTINGS_ENABLE_WEBTRANSPORT` (the one sent), draft-07
/// `SETTINGS_WEBTRANSPORT_MAX_SESSIONS` and draft-13
/// `SETTINGS_WT_MAX_SESSIONS`. A peer that sets any of them
/// non-zero offers WebTransport.
pub const WT_SETTING_IDS: [u64; 3] = [0x2b60_3742, 0xc671_706a, 0x14e9_cd29];

/// `SETTINGS_WT_ENABLED` of the later drafts (draft-15). Sent
/// next to the draft-02 id: WebKit on macOS opens no session to a server
/// that sends only the draft-02 one.
const WT_ENABLED: u64 = 0x2c7c_f000;

pub(crate) fn serialize_settings(s: &Settings) -> Vec<SettingPair> {
    let mut pairs = Vec::new();
    let mut put = |id, value| pairs.push(SettingPair { id, value });
    if let Some(v) = s.max_field_section_size {
        put(MAX_FIELD_SECTION_SIZE, v);
    }
    if let Some(v) = s.qpack_max_table_capacity {
        put(QPACK_MAX_TABLE_CAPACITY, v);
    }
    if let Some(v) = s.qpack_blocked_streams {
        put(QPACK_BLOCKED_STREAMS, v);
    }
    if s.enable_connect_protocol {
        put(ENABLE_CONNECT_PROTOCOL, 1);
    }
    if s.h3_datagram {
        put(H3_DATAGRAM, 1);
    }
    if s.webtransport {
        put(WT_SETTING_IDS[0], 1);
        put(WT_ENABLED, 1);
    }
    pairs
}

pub(crate) fn parse_settings(pairs: &[SettingPair]) -> Settings {
    let mut s = Settings::default();
    for p in pairs {
        match p.id {
            MAX_FIELD_SECTION_SIZE => s.max_field_section_size = Some(p.value),
            QPACK_MAX_TABLE_CAPACITY => s.qpack_max_table_capacity = Some(p.value),
            QPACK_BLOCKED_STREAMS => s.qpack_blocked_streams = Some(p.value),
            ENABLE_CONNECT_PROTOCOL => s.enable_connect_protocol = p.value != 0,
            H3_DATAGRAM => s.h3_datagram = p.value != 0,
            id if id == WT_ENABLED || WT_SETTING_IDS.contains(&id) => {
                s.webtransport |= p.value != 0
            }
            // RFC 9114 §7.2.4: unknown ids are ignored.
            _ => {}
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_peer_offers() {
        let s = Settings {
            enable_connect_protocol: true,
            h3_datagram: true,
            webtransport: true,
            ..Settings::default()
        };
        let pairs = serialize_settings(&s);
        for id in [0x2b60_3742, 0x2c7c_f000] {
            assert!(pairs.contains(&SettingPair { id, value: 1 }));
        }
        assert_eq!(parse_settings(&pairs), s);
        // the settings Chrome 159 sends: draft-02 WebTransport,
        // both HTTP datagram ids, a grease id
        let chrome = [
            (0x01, 0x10000),
            (0x06, 0x4000),
            (0x07, 0x64),
            (0x33, 1),
            (0xffd277, 1),
            (0x2b60_3742, 1),
            (0x0008_1dbe_8ebf, 0xaa65_c8ed),
        ]
        .map(|(id, value)| SettingPair { id, value });
        let got = parse_settings(&chrome);
        assert!(got.webtransport && got.h3_datagram && !got.enable_connect_protocol);
        assert_eq!(got.qpack_max_table_capacity, Some(0x10000));
        // the WebTransport settings WebKit 27.2 on macOS sends: the
        // draft-13 and draft-07 session limits and the draft-13 flow
        // control, no draft-02 id
        let safari = [
            (0x33, 1),
            (0x14e9_cd29, 1),
            (0xc671_706a, 1),
            (0x2b61, 0x80_0000),
            (0x2b64, 0x64),
            (0x2b65, 0x64),
        ]
        .map(|(id, value)| SettingPair { id, value });
        assert!(parse_settings(&safari).webtransport);
        // a zero value does not offer anything
        let off = parse_settings(&[SettingPair {
            id: 0x14e9_cd29,
            value: 0,
        }]);
        assert!(!off.webtransport);
    }
}
