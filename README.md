# akd

An auditable key directory (AKD), also known as a verifiable registry or authenticated dictionary. It stores a set of label to value mappings and lets a server prove to clients that a lookup result is correct, that the full history of a label is correct, and that the directory only ever grew in an append-only manner between two points in time. The main use case is key transparency, where the values are public keys and every client wants assurance that they all see the same directory.

## How it works

The directory is an append-only Merkle Patricia tree. Each batch of updates produces a new epoch and a new root hash that commits to the entire contents at that point in time.

A verifiable random function (VRF) maps each label to its position in the tree, so the tree itself reveals nothing about which labels are present. A client can verify the mapping for its own label but cannot enumerate anyone else's. Values are stored under hiding commitments, so the tree also reveals nothing about the values.

The server holds two secrets: the VRF private key and a commitment key derived from it. A client only needs the VRF public key and a root hash it trusts for a given epoch. From those it can verify three kinds of proof:

* A lookup proof shows that a label currently maps to a given value.
* A history proof shows every version a label has ever had (or a bounded suffix of the most recent versions).
* An append-only proof shows an auditor that between two epochs the directory only added entries and never removed or rewrote them.

The library is stateless with respect to storage. You provide the database backend and a place to keep the VRF key.

## Layout

The workspace has two crates.

* `akd` is the main library. It contains the `Directory` type, the publish, lookup, history and audit operations, the proof verification routines, and the storage manager with its in-memory reference backend.
* `akd_core` is the minimal core. It contains the hashing and configuration logic, the VRF, the wire types and their protobuf conversions, and the standalone proof verifiers. It can build without the standard library via the `nostd` feature.

## Requirements

Rust 1.96 or newer (edition 2024).

## Adding it as a dependency

The crates are not published under this name, so depend on the repository directly:

```toml
[dependencies]
akd = { git = "https://github.com/XoifaiI/Auditable-Key" }
```

## Quick start

Publish a batch, produce a lookup proof on the server, and verify it on the client.

```rust
use akd::append_only_zks::AzksParallelismConfig;
use akd::client::lookup_verify;
use akd::directory::Directory;
use akd::ecvrf::HardCodedAkdVRF;
use akd::storage::StorageManager;
use akd::storage::memory::AsyncInMemoryDatabase;
use akd::{AkdLabel, AkdValue, EpochHash};

// A configuration pins down the exact cryptographic operations. ExampleLabel is a
// sample domain separator; define your own for production (see Configuration below).
type Config = akd::ExperimentalConfiguration<akd::ExampleLabel>;

#[tokio::main]
async fn main() -> Result<(), akd::errors::AkdError> {
    let database = AsyncInMemoryDatabase::new();
    let storage = StorageManager::new_no_cache(database);
    let vrf = HardCodedAkdVRF {};
    let akd =
        Directory::<Config, _, _>::new(storage, vrf, AzksParallelismConfig::default()).await?;

    // Each publish advances the epoch and returns the new root hash.
    let EpochHash(_epoch, _root_hash) = akd
        .publish(vec![
            (AkdLabel::from("alice"), AkdValue::from("alice key v1")),
            (AkdLabel::from("bob"), AkdValue::from("bob key v1")),
        ])
        .await?;

    // On the server: generate a lookup proof for a label.
    let (proof, epoch_hash) = akd.lookup(AkdLabel::from("alice")).await?;

    // On the client: verify the proof against the public key and the epoch root hash.
    let public_key = akd.get_public_key().await?;
    let result = lookup_verify::<Config>(
        public_key.as_bytes(),
        epoch_hash.hash(),
        epoch_hash.epoch(),
        AkdLabel::from("alice"),
        proof,
    )?;
    assert_eq!(result.value, AkdValue::from("alice key v1"));

    Ok(())
}
```

## History proofs

`key_history` returns the versions of a label together with proofs. `HistoryParams::Complete` returns every version, while `HistoryParams::MostRecent(n)` returns at most the latest `n`. Verification of a `MostRecent` proof still proves that the newest returned version is the label's current latest version, so a server cannot use it to hide a more recent update.

```rust
use akd::client::key_history_verify;
use akd_core::verify::history::{HistoryParams, HistoryVerificationParams};

let (history_proof, epoch_hash) = akd
    .key_history(&AkdLabel::from("alice"), HistoryParams::Complete)
    .await?;

let results = key_history_verify::<Config>(
    public_key.as_bytes(),
    epoch_hash.hash(),
    epoch_hash.epoch(),
    AkdLabel::from("alice"),
    history_proof,
    HistoryVerificationParams::default(),
)?;
```

## Audit proofs

For a pair of epochs the server produces an append-only proof, and an auditor verifies it against the two root hashes.

```rust
use akd::auditor::audit_verify;

let proof = akd.audit(start_epoch, end_epoch).await?;
audit_verify::<Config>(vec![start_root_hash, end_root_hash], proof).await?;
```

## Bring your own storage

The directory is generic over the `Database` trait. `AsyncInMemoryDatabase` is a reference backend intended for tests and small or ephemeral deployments; it is not durable. For production you implement `Database` (and `StorageUtil`) over your own data layer such as Postgres or RocksDB.

One contract matters for correctness: `batch_set` must be atomic. A publish is committed as a single `batch_set` call, and the library relies on all or nothing semantics so that a partial failure leaves the directory recoverable at the previous epoch rather than corrupted. The trait documentation spells this out.

You wrap a backend in a `StorageManager`, which adds an optional read cache and transactional write batching:

```rust
// No cache.
let storage = StorageManager::new_no_cache(database);

// With a cache (item lifetime, byte limit, clean frequency).
let storage = StorageManager::new(database, cache_ttl, cache_size_bytes, clean_frequency);
```

## Bring your own VRF key

The directory is generic over `VRFKeyStorage`. `HardCodedAkdVRF` is for tests only. In production you implement `VRFKeyStorage::retrieve` to return your VRF private key bytes from a secure, persistent store. Initially the key is the bytes of an `ed25519-dalek` signing key.

## Configuration and domain separation

A `Configuration` fixes every cryptographic operation in the protocol, so the server and all of its clients must agree on it byte for byte. This fork ships `ExperimentalConfiguration<L>`, parameterized by a `DomainLabel` `L` whose bytes are mixed into every hash. `ExampleLabel` is a placeholder and must not be used in production. Define your own so your directory's hashes are isolated from every other deployment:

```rust
#[derive(Clone)]
struct MyApp;

impl akd::DomainLabel for MyApp {
    fn domain_label() -> &'static [u8] {
        b"MyApp v1"
    }
}

type Config = akd::ExperimentalConfiguration<MyApp>;
```

## Concurrency and durability

* Publishes are serialized for the whole read, modify, write cycle, so two concurrent publishes cannot race and lose an update.
* Lookups, history proofs and audits run concurrently with each other and with the compute phase of a publish. They are excluded only briefly while a publish commits, so a reader always observes a single consistent epoch and never a half applied one.
* If a write to the backend fails, the cache is flushed so it can never serve a value that was not persisted.

These guarantees assume a single `Directory` instance over a given `StorageManager`, and an atomic `batch_set` in your backend.

## Feature flags

`akd`:

* `default`: `public_auditing`, `parallel_vrf`, `preload_history`, `greedy_lookup_preload`, `experimental`
* `experimental`: enables `ExperimentalConfiguration`
* `public_auditing`: protobuf serialization of audit proofs for external auditors
* `parallel_vrf`: parallelize VRF computation during publish
* `preload_history`, `greedy_lookup_preload`: preload tree nodes to reduce storage round trips during proof generation
* `serde_serialization`: serde derives on the public types
* `tracing`, `tracing_instrument`: use tracing in place of log
* `runtime_metrics`: collect storage access counts and timings

`akd_core`:

* `default`: `vrf`, `experimental`
* `vrf`: VRF verification logic
* `protobuf`: wire format conversions for proofs
* `serde_serialization`: serde derives on the public types
* `nostd`: build without the standard library

## Testing

```
cargo test
cargo test -p akd_core --features protobuf,serde_serialization,public_tests,rand
```