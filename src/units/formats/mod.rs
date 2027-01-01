//! Units of the group `formats`, in parts that can be compiled separately.

#[cfg(feature = "formats")]
pub mod general;
#[cfg(feature = "formats-archive")]
pub mod archive;
#[cfg(feature = "formats-exe")]
pub mod exe;
#[cfg(feature = "formats-network")]
pub mod network;
#[cfg(feature = "formats-office")]
pub mod office;
#[cfg(feature = "formats-pe")]
pub mod pe;
#[cfg(feature = "formats-dotnet")]
pub mod dotnet;
