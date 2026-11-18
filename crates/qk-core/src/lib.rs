//! Types shared by QuantumKit components. No I/O and no cryptography lives here.

mod group;

pub use group::{Group, GroupClass, TlsVersion};
