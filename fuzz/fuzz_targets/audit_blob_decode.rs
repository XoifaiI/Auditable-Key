//! Fuzz the public-auditing surfaces an external auditor parses: the audit
//! blob name (string) and the audit blob payload (protobuf).

#![no_main]

use libfuzzer_sys::fuzz_target;
use std::convert::TryFrom;

use akd::local_auditing::{AuditBlob, AuditBlobName};

fuzz_target!(|data: &[u8]| {
    if let Ok(name_str) = std::str::from_utf8(data) {
        if let Ok(name) = AuditBlobName::try_from(name_str) {
            // A parsed name must re-render to a string that parses back to
            // the same value.
            let rendered = name.to_string();
            let re = AuditBlobName::try_from(rendered.as_str())
                .expect("re-rendered blob name failed to parse");
            assert_eq!(name, re, "audit blob name round trip");
        }
    }

    let blob = AuditBlob {
        name: AuditBlobName::default(),
        data: data.to_vec(),
    };
    // Decoding arbitrary payload bytes must return, not panic.
    let _ = blob.decode();
});
