//! Fuzz the ECVRF proof and public key decoders plus full verification:
//! none of these may panic on arbitrary bytes, and a decoded proof must
//! round-trip through to_bytes.

#![no_main]

use libfuzzer_sys::fuzz_target;
use std::convert::TryFrom;

use akd_core::ecvrf::{Output, Proof, VRFPublicKey};

fuzz_target!(|data: &[u8]| {
    if data.len() < 112 {
        return;
    }
    let (proof_bytes, rest) = data.split_at(80);
    let (pk_bytes, alpha) = rest.split_at(32);

    let proof = Proof::try_from(proof_bytes);
    let pk = VRFPublicKey::try_from(pk_bytes);

    if let Ok(proof) = &proof {
        // Output derivation must not panic, and encoding must round-trip.
        let _ = Output::from(proof);
        let re = Proof::try_from(&proof.to_bytes()[..]).expect("re-encoded proof failed to decode");
        assert_eq!(re.to_bytes(), proof.to_bytes(), "proof round trip");
    }

    if let (Ok(proof), Ok(pk)) = (proof, pk) {
        // Verification on attacker-controlled input must return, not panic.
        let _ = pk.verify(&proof, alpha);
    }
});
