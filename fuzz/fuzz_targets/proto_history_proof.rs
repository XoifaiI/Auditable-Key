//! Fuzz the HistoryProof wire decoding path (the largest proof structure),
//! plus the round-trip identity on successful decodes.

#![no_main]

use libfuzzer_sys::fuzz_target;
use protobuf::Message;
use std::convert::TryInto;

fuzz_target!(|data: &[u8]| {
    let Ok(wire) = akd_core::proto::specs::types::HistoryProof::parse_from_bytes(data) else {
        return;
    };
    let Ok(native): Result<akd_core::HistoryProof, _> = (&wire).try_into() else {
        return;
    };

    let re_wire: akd_core::proto::specs::types::HistoryProof = (&native).into();
    let re_native: akd_core::HistoryProof = (&re_wire)
        .try_into()
        .expect("re-encoded proof failed to decode");
    assert_eq!(native, re_native, "history proof round trip not identity");
});
