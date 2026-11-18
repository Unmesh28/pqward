use std::fmt;

use serde::{Deserialize, Serialize};

/// How a TLS key-exchange group stands against a quantum attacker.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GroupClass {
    /// A classical exchange combined with ML-KEM (RFC 10024).
    PostQuantumHybrid,
    /// ML-KEM on its own.
    PostQuantumPure,
    /// Elliptic-curve or finite-field Diffie-Hellman only.
    Classical,
    /// A code point this version does not recognise.
    Unknown,
}

/// A TLS named group, identified by its IANA code point.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Group {
    pub name: String,
    pub iana_id: u16,
    pub class: GroupClass,
}

impl Group {
    /// Classify an IANA "TLS Supported Groups" code point.
    pub fn from_iana(id: u16) -> Group {
        use GroupClass::{Classical, PostQuantumHybrid, PostQuantumPure, Unknown};
        let (name, class) = match id {
            0x11EC => ("X25519MLKEM768", PostQuantumHybrid),
            0x11EB => ("SecP256r1MLKEM768", PostQuantumHybrid),
            0x11ED => ("SecP384r1MLKEM1024", PostQuantumHybrid),
            0x0200 => ("MLKEM512", PostQuantumPure),
            0x0201 => ("MLKEM768", PostQuantumPure),
            0x0202 => ("MLKEM1024", PostQuantumPure),
            0x001D => ("X25519", Classical),
            0x001E => ("X448", Classical),
            0x0017 => ("secp256r1", Classical),
            0x0018 => ("secp384r1", Classical),
            0x0019 => ("secp521r1", Classical),
            0x0100 => ("ffdhe2048", Classical),
            0x0101 => ("ffdhe3072", Classical),
            0x0102 => ("ffdhe4096", Classical),
            0x0103 => ("ffdhe6144", Classical),
            0x0104 => ("ffdhe8192", Classical),
            _ => {
                return Group {
                    name: format!("unknown (0x{id:04X})"),
                    iana_id: id,
                    class: Unknown,
                }
            }
        };
        Group {
            name: name.to_string(),
            iana_id: id,
            class,
        }
    }

    /// True when the group resists a quantum attacker, hybrid or pure.
    pub fn is_post_quantum(&self) -> bool {
        matches!(
            self.class,
            GroupClass::PostQuantumHybrid | GroupClass::PostQuantumPure
        )
    }
}

/// The protocol a scanned endpoint speaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    #[default]
    Tls,
    Ssh,
}

/// TLS protocol versions QuantumKit can speak.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum TlsVersion {
    #[serde(rename = "1.2")]
    Tls12,
    #[serde(rename = "1.3")]
    Tls13,
}

impl fmt::Display for TlsVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            TlsVersion::Tls12 => "1.2",
            TlsVersion::Tls13 => "1.3",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_standard_groups() {
        for (id, name, class) in [
            (0x11EC, "X25519MLKEM768", GroupClass::PostQuantumHybrid),
            (0x11EB, "SecP256r1MLKEM768", GroupClass::PostQuantumHybrid),
            (0x11ED, "SecP384r1MLKEM1024", GroupClass::PostQuantumHybrid),
            (0x0200, "MLKEM512", GroupClass::PostQuantumPure),
            (0x0201, "MLKEM768", GroupClass::PostQuantumPure),
            (0x0202, "MLKEM1024", GroupClass::PostQuantumPure),
            (0x001D, "X25519", GroupClass::Classical),
            (0x0017, "secp256r1", GroupClass::Classical),
            (0x0018, "secp384r1", GroupClass::Classical),
            (0x0019, "secp521r1", GroupClass::Classical),
            (0x001E, "X448", GroupClass::Classical),
            (0x0100, "ffdhe2048", GroupClass::Classical),
        ] {
            let g = Group::from_iana(id);
            assert_eq!((g.name.as_str(), g.class), (name, class));
        }
    }

    #[test]
    fn unknown_group_is_named_by_id_and_not_post_quantum() {
        let g = Group::from_iana(0x6399);
        assert_eq!(g.name, "unknown (0x6399)");
        assert_eq!(g.class, GroupClass::Unknown);
        assert!(!g.is_post_quantum());
    }

    #[test]
    fn tls_version_serializes_as_dotted_string() {
        assert_eq!(
            serde_json::to_string(&TlsVersion::Tls13).unwrap(),
            "\"1.3\""
        );
        assert_eq!(TlsVersion::Tls12.to_string(), "1.2");
    }
}
