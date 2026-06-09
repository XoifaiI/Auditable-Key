//! Fuzz the attacker-reachable LookupProof wire decoding path:
//! protobuf bytes -> specs type -> native type, and (on success) assert the
//! native -> proto -> native round trip is the identity.

#![no_main]

use libfuzzer_sys::fuzz_target;
use protobuf::Message;
use std::convert::TryInto;

fuzz_target!(|data: &[u8]| {
    let Ok(wire) = akd_core::proto::specs::types::LookupProof::parse_from_bytes(data) else {
        return;
    };
    let Ok(native): Result<akd_core::LookupProof, _> = (&wire).try_into() else {
        return;
    };

    // Round trip: a successfully decoded proof must re-encode and re-decode
    // to an identical value (no silent canonicalization or data loss).
    let re_wire: akd_core::proto::specs::types::LookupProof = (&native).into();
    let re_native: akd_core::LookupProof = (&re_wire)
        .try_into()
        .expect("re-encoded proof failed to decode");
    assert_eq!(native, re_native, "lookup proof round trip not identity");
});
