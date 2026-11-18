//! Types shared by QuantumKit components. No I/O and no cryptography lives here.

mod cert;
mod group;
mod report;

pub use cert::CertInfo;
pub use group::{Group, GroupClass, Protocol, TlsVersion};
pub use report::{
    Evidence, Finding, Impersonation, Protection, ScanReport, TargetReport, UnknownReason,
    SCHEMA_VERSION,
};
