//! Chaos tests for the storage/cache layer: a partial storage failure must
//! never corrupt the directory or leave stale cache, and concurrent publishes
//! must not lose updates.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};

use crate::append_only_zks::AzksParallelismConfig;
use crate::client::lookup_verify;
use crate::directory::Directory;
use crate::ecvrf::HardCodedAkdVRF;
use crate::errors::StorageError;
use crate::storage::manager::StorageManager;
use crate::storage::memory::AsyncInMemoryDatabase;
use crate::storage::types::{DbRecord, KeyData, ValueState, ValueStateRetrievalFlag};
use crate::storage::{Database, DbSetState, Storable};
use crate::{AkdLabel, AkdValue};

type Config = crate::ExperimentalConfiguration<crate::ExampleLabel>;

// One-shot fault to inject on the next `batch_set` call.
const FAULT_NONE: u8 = 0;
// Fail writing nothing (models an atomic/transactional backend aborting).
const FAULT_ATOMIC: u8 = 1;
// Persist everything except the Azks epoch pointer, then fail (models a
// non-atomic backend whose final write was torn).
const FAULT_PARTIAL_NO_AZKS: u8 = 2;

/// An [AsyncInMemoryDatabase] wrapper that can inject a one-shot write failure.
#[derive(Clone)]
struct FaultyDb {
    inner: AsyncInMemoryDatabase,
    next_fault: Arc<AtomicU8>,
}

impl FaultyDb {
    fn new() -> Self {
        Self {
            inner: AsyncInMemoryDatabase::new(),
            next_fault: Arc::new(AtomicU8::new(FAULT_NONE)),
        }
    }
}

#[async_trait::async_trait]
impl Database for FaultyDb {
    async fn set(&self, record: DbRecord) -> Result<(), StorageError> {
        self.inner.set(record).await
    }

    async fn batch_set(
        &self,
        records: Vec<DbRecord>,
        state: DbSetState,
    ) -> Result<(), StorageError> {
        match self.next_fault.swap(FAULT_NONE, Ordering::SeqCst) {
            FAULT_ATOMIC => Err(StorageError::Connection(
                "injected atomic write failure".to_string(),
            )),
            FAULT_PARTIAL_NO_AZKS => {
                let partial: Vec<DbRecord> = records
                    .into_iter()
                    .filter(|r| !matches!(r, DbRecord::Azks(_)))
                    .collect();
                self.inner.batch_set(partial, state).await?;
                Err(StorageError::Connection(
                    "injected partial write failure".to_string(),
                ))
            }
            _ => self.inner.batch_set(records, state).await,
        }
    }

    async fn get<St: Storable>(&self, id: &St::StorageKey) -> Result<DbRecord, StorageError> {
        self.inner.get::<St>(id).await
    }

    async fn batch_get<St: Storable>(
        &self,
        ids: &[St::StorageKey],
    ) -> Result<Vec<DbRecord>, StorageError> {
        self.inner.batch_get::<St>(ids).await
    }

    async fn get_user_data(&self, username: &AkdLabel) -> Result<KeyData, StorageError> {
        self.inner.get_user_data(username).await
    }

    async fn get_user_state(
        &self,
        username: &AkdLabel,
        flag: ValueStateRetrievalFlag,
    ) -> Result<ValueState, StorageError> {
        self.inner.get_user_state(username, flag).await
    }

    async fn get_user_state_versions(
        &self,
        usernames: &[AkdLabel],
        flag: ValueStateRetrievalFlag,
    ) -> Result<HashMap<AkdLabel, (u64, AkdValue)>, StorageError> {
        self.inner.get_user_state_versions(usernames, flag).await
    }
}

/// Look a label up, assert it resolves to `expected`, and assert the proof verifies.
async fn assert_resolves_to<S: Database + 'static>(
    akd: &Directory<Config, S, HardCodedAkdVRF>,
    label: &str,
    expected: &str,
) {
    let (proof, root) = akd.lookup(AkdLabel::from(label)).await.unwrap();
    assert_eq!(
        proof.value,
        AkdValue::from(expected),
        "{label} should resolve to {expected}"
    );
    let vrf_pk = akd.get_public_key().await.unwrap();
    lookup_verify::<Config>(
        vrf_pk.as_bytes(),
        root.hash(),
        root.epoch(),
        AkdLabel::from(label),
        proof,
    )
    .expect("lookup proof should verify");
}

// An atomic commit failure must leave the directory exactly at the previous
// epoch, with no stale cache, and must not brick future publishes.
#[tokio::test]
async fn atomic_write_failure_keeps_directory_consistent() {
    let db = FaultyDb::new();
    let fault = db.next_fault.clone();
    // Cache ON so we exercise cache coherence under failure.
    let storage = StorageManager::new(db, None, None, None);
    let akd = Directory::<Config, _, _>::new(
        storage,
        HardCodedAkdVRF {},
        AzksParallelismConfig::default(),
    )
    .await
    .unwrap();

    let first = akd
        .publish(vec![(AkdLabel::from("alice"), AkdValue::from("v1"))])
        .await
        .unwrap();
    assert_eq!(first.epoch(), 1);

    // Arm an atomic failure for the next publish's commit write.
    fault.store(FAULT_ATOMIC, Ordering::SeqCst);
    let res = akd
        .publish(vec![(AkdLabel::from("alice"), AkdValue::from("v2"))])
        .await;
    assert!(
        res.is_err(),
        "publish must fail when the commit write fails"
    );

    // Epoch and root hash unchanged; no stale cache (alice still resolves to v1).
    let after = akd.get_epoch_hash().await.unwrap();
    assert_eq!(
        after.epoch(),
        1,
        "failed publish must not advance the epoch"
    );
    assert_eq!(after.hash(), first.hash(), "root hash must be unchanged");
    assert_resolves_to(&akd, "alice", "v1").await;

    // Not bricked: a subsequent publish succeeds and applies the new value.
    let third = akd
        .publish(vec![(AkdLabel::from("alice"), AkdValue::from("v2"))])
        .await
        .unwrap();
    assert_eq!(third.epoch(), 2);
    assert_resolves_to(&akd, "alice", "v2").await;
}

// Even a non-atomic backend that persists tree nodes/value states before failing
// the Azks write must not corrupt the *current* epoch: the epoch pointer doesn't
// advance, so the orphaned records stay invisible. (Full recovery across the
// failure requires an atomic backend, per the Database::batch_set contract.)
#[tokio::test]
async fn partial_write_does_not_corrupt_current_epoch() {
    let db = FaultyDb::new();
    let fault = db.next_fault.clone();
    let storage = StorageManager::new(db, None, None, None);
    let akd = Directory::<Config, _, _>::new(
        storage,
        HardCodedAkdVRF {},
        AzksParallelismConfig::default(),
    )
    .await
    .unwrap();

    let first = akd
        .publish(vec![(AkdLabel::from("alice"), AkdValue::from("v1"))])
        .await
        .unwrap();
    assert_eq!(first.epoch(), 1);

    fault.store(FAULT_PARTIAL_NO_AZKS, Ordering::SeqCst);
    let res = akd
        .publish(vec![(AkdLabel::from("bob"), AkdValue::from("b1"))])
        .await;
    assert!(res.is_err());

    // The epoch pointer never advanced, so the directory is still consistently at
    // epoch 1: alice resolves to v1 and the half-written bob is not visible.
    let after = akd.get_epoch_hash().await.unwrap();
    assert_eq!(
        after.epoch(),
        1,
        "epoch must not advance when the Azks write fails"
    );
    assert_eq!(after.hash(), first.hash());
    assert_resolves_to(&akd, "alice", "v1").await;
    assert!(
        akd.lookup(AkdLabel::from("bob")).await.is_err(),
        "a half-written label must not be resolvable"
    );
}

// Concurrent publishes must serialize cleanly: every one is applied (no lost
// updates), the epoch advances once per publish, and all labels verify.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_publishes_do_not_lose_updates() {
    const N: u64 = 8;
    let db = AsyncInMemoryDatabase::new();
    let storage = StorageManager::new(db, None, None, None);
    let akd = Arc::new(
        Directory::<Config, _, _>::new(
            storage,
            HardCodedAkdVRF {},
            AzksParallelismConfig::default(),
        )
        .await
        .unwrap(),
    );

    let mut handles = Vec::new();
    for i in 0..N {
        let akd = akd.clone();
        handles.push(tokio::spawn(async move {
            let label = AkdLabel::from(format!("user{i}").as_str());
            akd.publish(vec![(label, AkdValue::from("val"))]).await
        }));
    }
    for h in handles {
        h.await
            .unwrap()
            .expect("each concurrent publish should succeed");
    }

    // Every publish applied: epoch advanced N times and all labels are present.
    let epoch = akd.get_epoch_hash().await.unwrap().epoch();
    assert_eq!(
        epoch, N,
        "every concurrent publish must be applied (no lost updates)"
    );
    for i in 0..N {
        assert_resolves_to(akd.as_ref(), &format!("user{i}"), "val").await;
    }
}

// Reads must not deadlock against an in-flight publish, and every read must see a
// self-consistent epoch (either the pre- or post-publish state, never a mix).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reads_and_publish_overlap_cleanly() {
    const N: u64 = 20;
    let db = AsyncInMemoryDatabase::new();
    let storage = StorageManager::new(db, None, None, None);
    let akd = Arc::new(
        Directory::<Config, _, _>::new(
            storage,
            HardCodedAkdVRF {},
            AzksParallelismConfig::default(),
        )
        .await
        .unwrap(),
    );

    // Seed every label at "v0" (epoch 1).
    let seed: Vec<_> = (0..N)
        .map(|i| {
            (
                AkdLabel::from(format!("user{i}").as_str()),
                AkdValue::from("v0"),
            )
        })
        .collect();
    akd.publish(seed).await.unwrap();

    // Spawn a publish that updates every label to "v1" (epoch 2).
    let publisher = {
        let akd = akd.clone();
        tokio::spawn(async move {
            let upd: Vec<_> = (0..N)
                .map(|i| {
                    (
                        AkdLabel::from(format!("user{i}").as_str()),
                        AkdValue::from("v1"),
                    )
                })
                .collect();
            akd.publish(upd).await
        })
    };

    // Hammer lookups concurrently with the publish; each proof must verify and
    // resolve to a consistent value for its returned epoch.
    let mut readers = Vec::new();
    for _ in 0..8 {
        let akd = akd.clone();
        readers.push(tokio::spawn(async move {
            for i in 0..N {
                let label = AkdLabel::from(format!("user{i}").as_str());
                let (proof, root) = akd.lookup(label.clone()).await.unwrap();
                let value = String::from_utf8(proof.value.0.clone()).unwrap();
                assert!(value == "v0" || value == "v1", "unexpected value {value}");
                let vrf_pk = akd.get_public_key().await.unwrap();
                lookup_verify::<Config>(vrf_pk.as_bytes(), root.hash(), root.epoch(), label, proof)
                    .expect("concurrent lookup proof should verify");
            }
        }));
    }

    publisher.await.unwrap().expect("publish should succeed");
    for r in readers {
        r.await.unwrap();
    }

    // After the dust settles everything is at v1, epoch 2.
    assert_eq!(akd.get_epoch_hash().await.unwrap().epoch(), 2);
    for i in 0..N {
        assert_resolves_to(akd.as_ref(), &format!("user{i}"), "v1").await;
    }
}
