//! Defines the configuration trait and implementations for various configurations

mod traits;
pub use traits::{Configuration, DomainLabel, ExampleLabel};

#[cfg(feature = "public_tests")]
pub use traits::NamedConfiguration;

// Note(new_config): Update this when adding a new configuration

#[cfg(feature = "experimental")]
pub(crate) mod experimental;
#[cfg(feature = "experimental")]
pub use experimental::ExperimentalConfiguration;
