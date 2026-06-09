# akd fuzz targets

Coverage-guided fuzzing for the attacker-reachable parsing surfaces, the paths
that turn untrusted bytes (from a server, an auditor's blob store, or the
network) into native proof types.

## Targets

| Target | Surface |
| --- | --- |
| `proto_lookup_proof` | `LookupProof` protobuf decode + native round trip |
| `proto_history_proof` | `HistoryProof` protobuf decode + native round trip |
| `proto_audit_proof` | `SingleAppendOnlyProof` / `AppendOnlyProof` decode + round trip |
| `vrf_proof_decode` | ECVRF `Proof` / `VRFPublicKey` decode, `verify`, `to_bytes` round trip |
| `audit_blob_decode` | `AuditBlobName` string parse and `AuditBlob` payload decode |

Each target both asserts no panic on arbitrary input and, on a successful
decode, asserts the native -> wire -> native round trip is the identity (so a
decoder can never silently canonicalize or drop data an honest re-encode would
preserve).

## Running

Requires the nightly toolchain and `cargo-fuzz` (`cargo install cargo-fuzz`).

```
cargo +nightly fuzz run proto_lookup_proof
cargo +nightly fuzz run vrf_proof_decode -- -max_total_time=300
```

On Windows the MSVC AddressSanitizer runtime
(`clang_rt.asan_dynamic-x86_64.dll`) must be on `PATH`; it ships under
`VC/Tools/MSVC/<version>/bin/Hostx64/x64`. On Linux/macOS no extra setup is
needed.

CI runs a short smoke pass of every target on each push (see
`.github/workflows/ci.yml`); longer campaigns are run manually.
