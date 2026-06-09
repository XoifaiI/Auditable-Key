//! Fuzz the append-only (audit) proof wire decoding paths, both the
//! single-epoch and multi-epoch containers, plus round-trip identity.

#![no_main]

use libfuzzer_sys::fuzz_target;
use protobuf::Message;
use std::convert::TryInto;

fuzz_target!(|data: &[u8]| {
    if let Ok(wire) = akd_core::proto::specs::types::SingleAppendOnlyProof::parse_from_bytes(data)
        && let Ok(native) = TryInto::<akd_core::SingleAppendOnlyProof>::try_into(&wire)
    {
        let re_wire: akd_core::proto::specs::types::SingleAppendOnlyProof = (&native).into();
        let re_native: akd_core::SingleAppendOnlyProof = (&re_wire)
            .try_into()
            .expect("re-encoded proof failed to decode");
        assert_eq!(native, re_native, "single append-only round trip");
    }

    if let Ok(wire) = akd_core::proto::specs::types::AppendOnlyProof::parse_from_bytes(data)
        && let Ok(native) = TryInto::<akd_core::AppendOnlyProof>::try_into(&wire)
    {
        let re_wire: akd_core::proto::specs::types::AppendOnlyProof = (&native).into();
        let re_native: akd_core::AppendOnlyProof = (&re_wire)
            .try_into()
            .expect("re-encoded proof failed to decode");
        assert_eq!(native, re_native, "append-only round trip");
    }
});
