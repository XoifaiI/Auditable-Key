//! Contains the tests for ensuring that preloading of nodes works as intended

use akd_core::configuration::Configuration;

use crate::{
    AkdLabel, AkdValue,
    append_only_zks::AzksParallelismConfig,
    directory::Directory,
    ecvrf::HardCodedAkdVRF,
    errors::{AkdError, StorageError},
    storage::{manager::StorageManager, memory::AsyncInMemoryDatabase},
    tests::{MockLocalDatabase, setup_mocked_db},
    tree_node::TreeNodeWithPreviousValue,
};

test_config!(test_publish_op_makes_no_get_requests);
async fn test_publish_op_makes_no_get_requests<TC: Configuration>() -> Result<(), AkdError> {
    let test_db = AsyncInMemoryDatabase::new();

    let mut db = MockLocalDatabase {
        ..Default::default()
    };
    setup_mocked_db(&mut db, &test_db);

    let storage = StorageManager::new_no_cache(db);
    let vrf = HardCodedAkdVRF {};
    let akd = Directory::<TC, _, _>::new(storage, vrf, AzksParallelismConfig::default())
        .await
        .expect("Failed to create directory");

    // Two updates: ("hello10", "hello10") and ("hello11", "hello11")
    let mut updates = vec![];
    for i in 0..2 {
        updates.push((
            AkdLabel(format!("hello1{i}").as_bytes().to_vec()),
            AkdValue(format!("hello1{i}").as_bytes().to_vec()),
        ));
    }
    akd.publish(updates)
        .await
        .expect("Failed to do initial publish");

    // New mock that explodes on any tree-node "get" (which shouldn't happen).
    // Still backed by the same in-mem db, so previous data is present.
    let mut db2 = MockLocalDatabase {
        ..Default::default()
    };
    setup_mocked_db(&mut db2, &test_db);
    db2.expect_get::<TreeNodeWithPreviousValue>()
        .returning(|_| Err(StorageError::Other("Boom!".to_string())));

    let storage = StorageManager::new_no_cache(db2);
    let vrf = HardCodedAkdVRF {};
    let akd = Directory::<TC, _, _>::new(storage, vrf, AzksParallelismConfig::default())
        .await
        .expect("Failed to create directory");

    let mut updates = vec![];
    for i in 0..2 {
        updates.push((
            AkdLabel(format!("hello1{i}").as_bytes().to_vec()),
            AkdValue(format!("hello1{}", i + 1).as_bytes().to_vec()),
        ));
    }

    // Publish again; any mocked tree-node get would now return "boom"
    akd.publish(updates)
        .await
        .expect("Failed to do subsequent publish");

    Ok(())
}
