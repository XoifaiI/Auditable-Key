//! Tests for hashing

use super::*;

#[cfg(feature = "nostd")]
use alloc::vec;

#[test]
fn test_try_parse_digest() {
    let mut data = EMPTY_DIGEST;
    let digest = try_parse_digest(&data).unwrap();
    assert_eq!(EMPTY_DIGEST, digest);
    data[0] = 1;
    let digest = try_parse_digest(&data).unwrap();
    assert_ne!(EMPTY_DIGEST, digest);

    let data_bad_length = vec![0u8; DIGEST_BYTES + 1];
    assert!(try_parse_digest(&data_bad_length).is_err());
}

// Hash bandwidth. Run with:
//   cargo test -p akd_core --release --features experimental \
//       hash::tests::bench_hash_throughput -- --ignored --nocapture
#[cfg(feature = "experimental")]
#[test]
#[ignore = "benchmark; run with --release --ignored --nocapture"]
fn bench_hash_throughput() {
    use std::hint::black_box;
    use std::time::Instant;

    // Streaming throughput over one large buffer (best case for SIMD).
    let big = vec![0xa5u8; 64 * 1024 * 1024];
    let iters = 8u64;
    let start = Instant::now();
    for _ in 0..iters {
        black_box(blake3::hash(black_box(&big)));
    }
    let dur = start.elapsed();
    let gbps = (big.len() as u64 * iters) as f64 / dur.as_secs_f64() / 1e9;
    println!("blake3 streaming (64 MiB buf): {gbps:.2} GB/s");

    // AKD's actual regime: huge numbers of tiny (32 byte) hashes.
    let small = [0xa5u8; 32];
    let n = 5_000_000u64;
    let start = Instant::now();
    for _ in 0..n {
        black_box(blake3::hash(black_box(&small)));
    }
    let dur = start.elapsed();
    println!(
        "blake3 32-byte inputs        : {:.0} hashes/s = {:.3} GB/s effective",
        n as f64 / dur.as_secs_f64(),
        (n * 32) as f64 / dur.as_secs_f64() / 1e9
    );
}
