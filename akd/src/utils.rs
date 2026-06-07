// Creates a big-endian 32-byte array from a u64, bytes at the front.
#[cfg(any(test, feature = "public_tests"))]
pub(crate) fn byte_arr_from_u64(input_int: u64) -> [u8; 32] {
    let mut output_arr = [0u8; 32];
    let input_arr = input_int.to_be_bytes();
    output_arr[..8].clone_from_slice(&input_arr[..8]);
    output_arr
}

#[allow(unused)]
#[cfg(any(test, feature = "public_tests"))]
pub(crate) fn random_label(rng: &mut impl rand::RngExt) -> crate::NodeLabel {
    crate::NodeLabel {
        label_val: rng.random::<[u8; 32]>(),
        label_len: 256,
    }
}

// NOTE(new_config): Add a new configuration here

/// Macro used for running tests with different configurations
#[cfg(any(test, feature = "public_tests"))]
#[macro_export]
macro_rules! test_config {
    ( $x:ident ) => {
        paste::paste! {
            #[cfg(feature = "experimental")]
            #[tokio::test]
            async fn [<$x _ experimental_config>]() -> Result<(), AkdError> {
                $x::<$crate::ExperimentalConfiguration<$crate::ExampleLabel>>().await
            }
        }
    };
}
