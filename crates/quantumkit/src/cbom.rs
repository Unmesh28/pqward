//! A cryptographic bill of materials (CBOM) in CycloneDX 1.6 format: the scan
//! report restated as an inventory that other tools can read.
//!
//! Only what the scan observed goes in. Each assessed endpoint becomes a protocol
//! asset; the algorithms it was seen to use become algorithm assets, listed once
//! however many endpoints share them; a certificate that was seen becomes a
//! certificate asset. Dependencies link an endpoint to what it uses.
//!
//! Algorithm names in an SSH offer come from the scanned server. Nothing is
//! claimed about a name the scan does not recognise: it is listed, typed
//! "unknown", with no security category.

use std::collections::{BTreeMap, BTreeSet};

use qk_core::{GroupClass, Protection, Protocol, ScanReport, TargetReport};
use serde_json::{json, Value};

/// Build the inventory. `serial` and `timestamp` are passed in so that the
/// document is a pure function of its inputs.
pub fn cbom(report: &ScanReport, serial: &str, timestamp: &str) -> Value {
    // Keyed by bom-ref, so an algorithm used by several endpoints is listed once.
    let mut algorithms: BTreeMap<String, Value> = BTreeMap::new();
    let mut assets = Vec::new();
    let mut dependencies = Vec::new();
    let mut seen_targets = BTreeSet::new();

    for target in &report.targets {
        // Nothing was observed about a target that could not be reached.
        let observed = target.max_tls_version.is_some()
            || target.pq_group.is_some()
            || target.preferred_group.is_some()
            || target.ssh_kex.is_some();
        // A target named twice is one endpoint.
        if !observed || !seen_targets.insert(target.target.as_str()) {
            continue;
        }
        let name = &target.target;
        let protocol_ref = format!("protocol:{name}");
        // Ordered, and free of repeats however often a server repeats a name.
        let mut key_exchanges: Vec<String> = Vec::new();
        let mut uses: Vec<String> = Vec::new();
        let add = |list: &mut Vec<String>, reference: String| {
            if !list.contains(&reference) {
                list.push(reference);
            }
        };

        match target.protocol {
            Protocol::Tls => {
                // What a browser-like client got, and what the server can do.
                for group in [&target.preferred_group, &target.pq_group]
                    .into_iter()
                    .flatten()
                {
                    let reference = key_exchange_ref(&group.value.name);
                    algorithms
                        .entry(reference.clone())
                        .or_insert_with(|| tls_group(&group.value.name, group.value.class));
                    add(&mut key_exchanges, reference);
                }
            }
            Protocol::Ssh => {
                for offered in target.ssh_kex.iter().flat_map(|kex| &kex.value) {
                    let reference = key_exchange_ref(offered);
                    algorithms
                        .entry(reference.clone())
                        .or_insert_with(|| ssh_key_exchange(offered));
                    add(&mut key_exchanges, reference);
                }
                for host_key in target.ssh_host_keys.iter().flat_map(|keys| &keys.value) {
                    let reference = signature_ref(host_key);
                    algorithms
                        .entry(reference.clone())
                        .or_insert_with(|| signature(host_key));
                    add(&mut uses, reference);
                }
            }
        }
        for reference in &key_exchanges {
            add(&mut uses, reference.clone());
        }

        let mut protocol = json!({
            "type": match target.protocol {
                Protocol::Tls => "tls",
                Protocol::Ssh => "ssh",
            },
        });
        if let Some(version) = &target.max_tls_version {
            protocol["version"] = json!(version.value.to_string());
        }
        if let Some(cipher) = &target.cipher {
            protocol["cipherSuites"] = json!([{
                "name": cipher.value,
                "algorithms": key_exchanges,
            }]);
        }

        if let Some(certificate) = &target.certificate {
            let certificate_ref = format!("certificate:{name}");
            let key_ref = format!("public-key:{name}");
            let key_algorithm = signature_ref(&certificate.value.key_algorithm);
            let signature_algorithm = signature_ref(&certificate.value.signature_algorithm);
            algorithms
                .entry(key_algorithm.clone())
                .or_insert_with(|| signature(&certificate.value.key_algorithm));
            algorithms
                .entry(signature_algorithm.clone())
                .or_insert_with(|| signature(&certificate.value.signature_algorithm));
            assets.push(json!({
                "type": "cryptographic-asset",
                "bom-ref": key_ref,
                "name": format!("public key of {name}"),
                "cryptoProperties": {
                    "assetType": "related-crypto-material",
                    "relatedCryptoMaterialProperties": {
                        "type": "public-key",
                        "algorithmRef": key_algorithm,
                    },
                },
            }));
            assets.push(json!({
                "type": "cryptographic-asset",
                "bom-ref": certificate_ref,
                "name": format!("certificate of {name}"),
                "cryptoProperties": {
                    "assetType": "certificate",
                    "certificateProperties": {
                        "notValidAfter": certificate.value.not_after,
                        "signatureAlgorithmRef": signature_algorithm,
                        "subjectPublicKeyRef": key_ref,
                        "certificateFormat": "X.509",
                    },
                },
            }));
            dependencies.push(json!({ "ref": key_ref, "dependsOn": [key_algorithm] }));
            let mut needs = vec![key_ref.clone()];
            add(&mut needs, signature_algorithm);
            dependencies.push(json!({ "ref": certificate_ref, "dependsOn": needs }));
            add(&mut uses, certificate_ref);
        }

        assets.push(json!({
            "type": "cryptographic-asset",
            "bom-ref": protocol_ref,
            "name": match target.protocol {
                Protocol::Tls => "TLS",
                Protocol::Ssh => "SSH",
            },
            "cryptoProperties": {
                "assetType": "protocol",
                "protocolProperties": protocol,
            },
            "properties": properties(target),
        }));
        dependencies.push(json!({ "ref": protocol_ref, "dependsOn": uses }));
    }

    let mut components: Vec<Value> = algorithms.into_values().collect();
    components.extend(assets);
    json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": serial,
        "version": 1,
        "metadata": {
            "timestamp": timestamp,
            "tools": {
                "components": [{
                    "type": "application",
                    "name": "quantumkit",
                    "version": env!("CARGO_PKG_VERSION"),
                }],
            },
        },
        "components": components,
        "dependencies": dependencies,
    })
}

/// What the scan concluded and how it knows, as name-value pairs on the endpoint.
fn properties(target: &TargetReport) -> Vec<Value> {
    let property = |name: &str, value: &str| json!({ "name": name, "value": value });
    let mut properties = vec![
        property("quantumkit:target", &target.target),
        property(
            "quantumkit:recorded-traffic-protection",
            match target.recorded_traffic {
                Protection::Protected => "protected",
                Protection::NotProtected => "not_protected",
                Protection::Unknown => "unknown",
            },
        ),
        property("quantumkit:evidence", "observed"),
    ];
    if let Some(note) = &target.note {
        // The verdict must not travel without its qualifier.
        properties.push(property("quantumkit:chosen-by", note));
    }
    if let Some(address) = &target.address {
        properties.push(property("quantumkit:address", address));
    }
    if let Some(accepted) = target.classical_accepted {
        properties.push(property(
            "quantumkit:classical-key-exchange-accepted",
            if accepted { "true" } else { "false" },
        ));
    }
    if let Some(problem) = &target.certificate_error {
        properties.push(property("quantumkit:certificate-problem", problem));
    }
    properties
}

// Key exchanges and signatures get separate references: the same name can turn
// up as both in what a server sends, and one must not overwrite the other.
fn key_exchange_ref(name: &str) -> String {
    format!("algorithm:key-exchange:{name}")
}

fn signature_ref(name: &str) -> String {
    format!("algorithm:signature:{name}")
}

fn algorithm(reference: String, name: &str, properties: Value) -> Value {
    json!({
        "type": "cryptographic-asset",
        "bom-ref": reference,
        "name": name,
        "cryptoProperties": {
            "assetType": "algorithm",
            "algorithmProperties": properties,
        },
    })
}

/// A TLS key-exchange group. Its name and class come from QuantumKit's own table
/// of registered groups, never from the server.
fn tls_group(name: &str, class: GroupClass) -> Value {
    let ml_kem = if name.ends_with("MLKEM1024") {
        Some(("1024", 5))
    } else if name.ends_with("MLKEM768") {
        Some(("768", 3))
    } else if name.ends_with("MLKEM512") {
        Some(("512", 1))
    } else {
        None
    };
    let mut properties = json!({
        "primitive": match class {
            // A classical exchange combined with ML-KEM.
            GroupClass::PostQuantumHybrid => "combiner",
            GroupClass::PostQuantumPure => "kem",
            GroupClass::Classical => "key-agree",
            GroupClass::Unknown => "unknown",
        },
    });
    match (class, ml_kem) {
        (GroupClass::PostQuantumHybrid | GroupClass::PostQuantumPure, Some((set, category))) => {
            properties["parameterSetIdentifier"] = json!(set);
            properties["nistQuantumSecurityLevel"] = json!(category);
        }
        // Zero means no post-quantum security category is met.
        (GroupClass::Classical, _) => properties["nistQuantumSecurityLevel"] = json!(0),
        _ => {}
    }
    algorithm(key_exchange_ref(name), name, properties)
}

/// An SSH key exchange. The name was sent by the server, so only exact, known
/// names are described.
fn ssh_key_exchange(name: &str) -> Value {
    let hybrid = |set: &str, category: Option<u8>| {
        let mut properties = json!({ "primitive": "combiner", "parameterSetIdentifier": set });
        if let Some(category) = category {
            properties["nistQuantumSecurityLevel"] = json!(category);
        }
        properties
    };
    let classical = name == "curve25519-sha256"
        || name == "curve25519-sha256@libssh.org"
        || name.starts_with("ecdh-sha2-nistp")
        || name.starts_with("diffie-hellman-group");
    let properties = match name {
        "mlkem768x25519-sha256" | "mlkem768nistp256-sha256" => hybrid("768", Some(3)),
        "mlkem1024nistp384-sha384" => hybrid("1024", Some(5)),
        // Post-quantum, but not a NIST standard: no category is claimed for it.
        "sntrup761x25519-sha512" | "sntrup761x25519-sha512@openssh.com" => hybrid("761", None),
        _ if classical => json!({ "primitive": "key-agree", "nistQuantumSecurityLevel": 0 }),
        _ => json!({ "primitive": "unknown" }),
    };
    algorithm(key_exchange_ref(name), name, properties)
}

/// A signature algorithm, as named in a certificate or an SSH host key list.
fn signature(name: &str) -> Value {
    let mut properties = json!({ "primitive": "signature" });
    let ml_dsa = match name {
        "ML-DSA-44" => Some(("44", 2)),
        "ML-DSA-65" => Some(("65", 3)),
        "ML-DSA-87" => Some(("87", 5)),
        _ => None,
    };
    // Classical families QuantumKit recognises, in certificate and SSH spelling.
    let classical = ["RSA", "ECDSA", "Ed25519", "Ed448"]
        .iter()
        .any(|family| name.starts_with(family))
        || [
            "ssh-ed25519",
            "ssh-ed448",
            "ssh-rsa",
            "ssh-dss",
            "rsa-sha2-",
            "ecdsa-sha2-nistp",
            "sk-ssh-ed25519",
            "sk-ecdsa-sha2-nistp",
        ]
        .iter()
        .any(|prefix| name.starts_with(prefix));
    if let Some((set, category)) = ml_dsa {
        properties["parameterSetIdentifier"] = json!(set);
        properties["nistQuantumSecurityLevel"] = json!(category);
    } else if classical {
        properties["nistQuantumSecurityLevel"] = json!(0);
        if let Some(bits) = name
            .strip_prefix("RSA ")
            .filter(|bits| !bits.is_empty() && bits.bytes().all(|b| b.is_ascii_digit()))
        {
            properties["parameterSetIdentifier"] = json!(bits);
        }
    }
    // Anything else is listed without a category: unknown is not the same as unsafe.
    algorithm(signature_ref(name), name, properties)
}

/// A fresh random serial number, `urn:uuid:` followed by a version 4 UUID.
pub fn serial_number() -> String {
    let mut bytes = [0u8; 16];
    // If the system has no randomness the serial is all zeros apart from the
    // version bits: still well formed, and an inventory is not a secret.
    let _ = aws_lc_rs::rand::fill(&mut bytes);
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    format!(
        "urn:uuid:{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    )
}

#[cfg(test)]
mod tests {
    use qk_core::{
        CertInfo, Finding, Group, GroupClass, Impersonation, Protection, Protocol, ScanReport,
        TargetReport, TlsVersion, UnknownReason, SCHEMA_VERSION,
    };
    use serde_json::Value;

    use super::cbom;

    const SERIAL: &str = "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79";
    const TIME: &str = "2026-11-18T12:00:00Z";

    /// The official schema, with its references to two sibling files (SPDX licence
    /// identifiers and signatures, neither of which appears in our output) opened up.
    fn validator() -> jsonschema::Validator {
        fn open_external_refs(value: &mut Value) {
            match value {
                Value::Object(map) => {
                    let external = map
                        .get("$ref")
                        .and_then(Value::as_str)
                        .is_some_and(|target| !target.starts_with('#'));
                    if external {
                        map.clear();
                    }
                    map.values_mut().for_each(open_external_refs);
                }
                Value::Array(items) => items.iter_mut().for_each(open_external_refs),
                _ => {}
            }
        }
        let mut schema: Value = serde_json::from_str(include_str!(
            "../tests/fixtures/cyclonedx/bom-1.6.schema.json"
        ))
        .unwrap();
        open_external_refs(&mut schema);
        jsonschema::options()
            .should_validate_formats(true)
            .build(&schema)
            .unwrap()
    }

    fn assert_valid(document: &Value) {
        let errors: Vec<String> = validator()
            .iter_errors(document)
            .map(|error| format!("{} at {}", error, error.instance_path()))
            .collect();
        assert!(errors.is_empty(), "{errors:#?}\n{document:#}");
    }

    fn report(targets: Vec<TargetReport>) -> ScanReport {
        ScanReport {
            schema_version: SCHEMA_VERSION,
            targets,
        }
    }

    fn certificate(key: &str, signature: &str) -> Option<Finding<CertInfo>> {
        Some(Finding::observed(CertInfo {
            key_algorithm: key.to_string(),
            signature_algorithm: signature.to_string(),
            not_after: "2027-03-01T00:00:00Z".to_string(),
            post_quantum: key.starts_with("ML-DSA"),
        }))
    }

    fn tls(
        name: &str,
        preferred: u16,
        pq: Option<u16>,
        key: &str,
        signature: &str,
    ) -> TargetReport {
        TargetReport {
            address: Some("203.0.113.5:443".to_string()),
            recorded_traffic: if pq.is_some() && Group::from_iana(preferred).is_post_quantum() {
                Protection::Protected
            } else {
                Protection::NotProtected
            },
            unknown_reason: None,
            pq_group: pq.map(|id| Finding::observed(Group::from_iana(id))),
            preferred_group: Some(Finding::observed(Group::from_iana(preferred))),
            classical_accepted: Some(true),
            max_tls_version: Some(Finding::observed(TlsVersion::Tls13)),
            cipher: Some(Finding::observed("TLS_AES_256_GCM_SHA384".to_string())),
            impersonation: Impersonation::NotYet,
            certificate: certificate(key, signature),
            ..TargetReport::unknown(name, UnknownReason::Unreachable, None)
        }
    }

    fn ssh() -> TargetReport {
        let kex = ["mlkem768x25519-sha256", "curve25519-sha256"];
        TargetReport {
            protocol: Protocol::Ssh,
            recorded_traffic: Protection::Protected,
            unknown_reason: None,
            pq_group: Some(Finding::observed(Group {
                name: kex[0].to_string(),
                iana_id: 0,
                class: GroupClass::PostQuantumHybrid,
            })),
            ssh_kex: Some(Finding::observed(kex.map(str::to_string).to_vec())),
            ssh_host_keys: Some(Finding::observed(vec!["ssh-ed25519".to_string()])),
            ..TargetReport::unknown("ssh://git.example.com:22", UnknownReason::Unreachable, None)
        }
    }

    fn components(document: &Value) -> &Vec<Value> {
        document["components"].as_array().unwrap()
    }

    fn component<'a>(document: &'a Value, reference: &str) -> &'a Value {
        components(document)
            .iter()
            .find(|component| component["bom-ref"] == reference)
            .unwrap_or_else(|| panic!("no component {reference} in {document:#}"))
    }

    #[test]
    fn a_protected_tls_target_is_a_valid_inventory() {
        let document = cbom(
            &report(vec![tls(
                "shop.example.com:443",
                0x11EC,
                Some(0x11EC),
                "ECDSA P-256",
                "ECDSA with SHA-384",
            )]),
            SERIAL,
            TIME,
        );
        assert_valid(&document);
        assert_eq!(document["bomFormat"], "CycloneDX");
        assert_eq!(document["specVersion"], "1.6");
        assert_eq!(document["serialNumber"], SERIAL);
        assert_eq!(document["metadata"]["timestamp"], TIME);
        assert_eq!(
            document["metadata"]["tools"]["components"][0]["name"],
            "quantumkit"
        );

        let protocol = component(&document, "protocol:shop.example.com:443");
        assert_eq!(protocol["type"], "cryptographic-asset");
        let properties = &protocol["cryptoProperties"]["protocolProperties"];
        assert_eq!(properties["type"], "tls");
        assert_eq!(properties["version"], "1.3");
        assert_eq!(
            properties["cipherSuites"][0]["name"],
            "TLS_AES_256_GCM_SHA384"
        );
        assert_eq!(
            properties["cipherSuites"][0]["algorithms"][0],
            "algorithm:key-exchange:X25519MLKEM768"
        );

        let hybrid = component(&document, "algorithm:key-exchange:X25519MLKEM768");
        let algorithm = &hybrid["cryptoProperties"]["algorithmProperties"];
        assert_eq!(algorithm["primitive"], "combiner");
        assert_eq!(algorithm["parameterSetIdentifier"], "768");
        assert_eq!(algorithm["nistQuantumSecurityLevel"], 3);

        let key = component(&document, "algorithm:signature:ECDSA P-256");
        assert_eq!(
            key["cryptoProperties"]["algorithmProperties"]["primitive"],
            "signature"
        );
        assert_eq!(
            key["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"],
            0
        );

        let certificate = component(&document, "certificate:shop.example.com:443");
        let properties = &certificate["cryptoProperties"]["certificateProperties"];
        assert_eq!(properties["notValidAfter"], "2027-03-01T00:00:00Z");
        assert_eq!(
            properties["signatureAlgorithmRef"],
            "algorithm:signature:ECDSA with SHA-384"
        );
        assert_eq!(
            properties["subjectPublicKeyRef"],
            "public-key:shop.example.com:443"
        );
    }

    #[test]
    fn what_was_observed_is_recorded_as_properties() {
        let document = cbom(
            &report(vec![tls(
                "api.example.com:8443",
                0x1D,
                None,
                "RSA 2048",
                "RSA with SHA-256",
            )]),
            SERIAL,
            TIME,
        );
        assert_valid(&document);
        let protocol = component(&document, "protocol:api.example.com:8443");
        let property = |name: &str| {
            protocol["properties"]
                .as_array()
                .unwrap()
                .iter()
                .find(|property| property["name"] == name)
                .map(|property| property["value"].as_str().unwrap().to_string())
        };
        assert_eq!(
            property("quantumkit:target").as_deref(),
            Some("api.example.com:8443")
        );
        assert_eq!(
            property("quantumkit:address").as_deref(),
            Some("203.0.113.5:443")
        );
        assert_eq!(
            property("quantumkit:recorded-traffic-protection").as_deref(),
            Some("not_protected")
        );
        assert_eq!(property("quantumkit:evidence").as_deref(), Some("observed"));
        let classical = component(&document, "algorithm:key-exchange:X25519");
        assert_eq!(
            classical["cryptoProperties"]["algorithmProperties"]["primitive"],
            "key-agree"
        );
        assert_eq!(
            classical["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"],
            0
        );
        let rsa = component(&document, "algorithm:signature:RSA 2048");
        assert_eq!(
            rsa["cryptoProperties"]["algorithmProperties"]["parameterSetIdentifier"],
            "2048"
        );
    }

    #[test]
    fn algorithms_shared_by_targets_appear_once_and_are_linked() {
        let document = cbom(
            &report(vec![
                tls(
                    "a.example:443",
                    0x11EC,
                    Some(0x11EC),
                    "ECDSA P-256",
                    "ECDSA with SHA-256",
                ),
                tls(
                    "b.example:443",
                    0x11EC,
                    Some(0x11EC),
                    "ECDSA P-256",
                    "ECDSA with SHA-256",
                ),
            ]),
            SERIAL,
            TIME,
        );
        assert_valid(&document);
        let references: Vec<&str> = components(&document)
            .iter()
            .map(|component| component["bom-ref"].as_str().unwrap())
            .collect();
        let mut unique = references.clone();
        unique.sort_unstable();
        unique.dedup();
        assert_eq!(references.len(), unique.len(), "{references:?}");
        assert_eq!(
            references
                .iter()
                .filter(|r| r.starts_with("protocol:"))
                .count(),
            2
        );
        assert_eq!(
            references
                .iter()
                .filter(|r| **r == "algorithm:key-exchange:X25519MLKEM768")
                .count(),
            1
        );

        // Every dependency points at a component that exists.
        for dependency in document["dependencies"].as_array().unwrap() {
            assert!(references.contains(&dependency["ref"].as_str().unwrap()));
            for target in dependency["dependsOn"].as_array().unwrap() {
                assert!(references.contains(&target.as_str().unwrap()), "{target}");
            }
        }
        let protocol = document["dependencies"]
            .as_array()
            .unwrap()
            .iter()
            .find(|dependency| dependency["ref"] == "protocol:a.example:443")
            .unwrap();
        let depends_on = protocol["dependsOn"].as_array().unwrap();
        assert!(depends_on.contains(&Value::from("algorithm:key-exchange:X25519MLKEM768")));
        assert!(depends_on.contains(&Value::from("certificate:a.example:443")));
    }

    #[test]
    fn post_quantum_signatures_carry_their_nist_category() {
        let document = cbom(
            &report(vec![tls(
                "pq.example:443",
                0x0202,
                Some(0x0202),
                "ML-DSA-65",
                "ML-DSA-87",
            )]),
            SERIAL,
            TIME,
        );
        assert_valid(&document);
        let level = |reference: &str| {
            component(&document, reference)["cryptoProperties"]["algorithmProperties"]
                ["nistQuantumSecurityLevel"]
                .clone()
        };
        assert_eq!(level("algorithm:signature:ML-DSA-65"), 3);
        assert_eq!(level("algorithm:signature:ML-DSA-87"), 5);
        assert_eq!(level("algorithm:key-exchange:MLKEM1024"), 5);
        assert_eq!(
            component(&document, "algorithm:key-exchange:MLKEM1024")["cryptoProperties"]
                ["algorithmProperties"]["primitive"],
            "kem"
        );
    }

    #[test]
    fn an_ssh_target_is_a_valid_inventory() {
        let document = cbom(&report(vec![ssh()]), SERIAL, TIME);
        assert_valid(&document);
        let protocol = component(&document, "protocol:ssh://git.example.com:22");
        assert_eq!(
            protocol["cryptoProperties"]["protocolProperties"]["type"],
            "ssh"
        );
        let hybrid = component(&document, "algorithm:key-exchange:mlkem768x25519-sha256");
        assert_eq!(
            hybrid["cryptoProperties"]["algorithmProperties"]["primitive"],
            "combiner"
        );
        assert_eq!(
            hybrid["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"],
            3
        );
        component(&document, "algorithm:key-exchange:curve25519-sha256");
        component(&document, "algorithm:signature:ssh-ed25519");
    }

    #[test]
    fn a_target_that_could_not_be_assessed_adds_nothing() {
        let unreachable =
            TargetReport::unknown("gone.example:443", UnknownReason::Unreachable, None);
        let document = cbom(&report(vec![unreachable]), SERIAL, TIME);
        assert_valid(&document);
        assert!(components(&document).is_empty());
        assert_valid(&cbom(&report(vec![]), SERIAL, TIME));
    }

    #[test]
    fn serial_numbers_are_well_formed_and_differ() {
        let (first, second) = (super::serial_number(), super::serial_number());
        assert_ne!(first, second);
        let document = cbom(&report(vec![]), &first, TIME);
        assert_valid(&document);
        assert_eq!(first.len(), "urn:uuid:".len() + 36);
        // Version 4, RFC 4122 variant.
        assert_eq!(&first[23..24], "4");
        assert!(matches!(&first[28..29], "8" | "9" | "a" | "b"));
    }

    #[test]
    fn the_schema_check_is_not_vacuous() {
        let mut document = cbom(
            &report(vec![tls(
                "a.example:443",
                0x11EC,
                Some(0x11EC),
                "ECDSA P-256",
                "ECDSA with SHA-256",
            )]),
            SERIAL,
            TIME,
        );
        document["components"][0]["cryptoProperties"]["algorithmProperties"]["primitive"] =
            Value::from("not-a-primitive");
        assert!(validator().iter_errors(&document).next().is_some());

        let mut document = cbom(&report(vec![]), SERIAL, TIME);
        document["metadata"]["timestamp"] = Value::from("yesterday");
        assert!(validator().iter_errors(&document).next().is_some());

        let mut document = cbom(&report(vec![]), "not-a-serial", TIME);
        assert!(validator().iter_errors(&document).next().is_some());
        document["serialNumber"] = Value::from(SERIAL);
        assert_valid(&document);
    }

    fn properties_of<'a>(document: &'a Value, reference: &str) -> &'a Value {
        &component(document, reference)["cryptoProperties"]["algorithmProperties"]
    }

    #[test]
    fn a_target_listed_twice_appears_once() {
        let twice = vec![
            tls(
                "a.example:443",
                0x11EC,
                Some(0x11EC),
                "ECDSA P-256",
                "ECDSA with SHA-256",
            ),
            tls(
                "a.example:443",
                0x11EC,
                Some(0x11EC),
                "ECDSA P-256",
                "ECDSA with SHA-256",
            ),
        ];
        let document = cbom(&report(twice), SERIAL, TIME);
        assert_valid(&document);
        let protocols = components(&document)
            .iter()
            .filter(|component| component["bom-ref"] == "protocol:a.example:443")
            .count();
        assert_eq!(protocols, 1);
    }

    #[test]
    fn names_a_server_repeats_do_not_break_the_document() {
        let mut target = ssh();
        target.ssh_host_keys = Some(Finding::observed(vec![
            "ssh-ed25519".to_string(),
            "ssh-ed25519".to_string(),
        ]));
        target.ssh_kex = Some(Finding::observed(vec![
            "mlkem768x25519-sha256".to_string(),
            "mlkem768x25519-sha256".to_string(),
        ]));
        assert_valid(&cbom(&report(vec![target]), SERIAL, TIME));
    }

    #[test]
    fn nothing_is_claimed_about_names_the_scan_does_not_recognise() {
        let mut target = ssh();
        target.ssh_kex = Some(Finding::observed(vec![
            "mlkem768x25519-sha256".to_string(),
            "totally-fake-mlkem1024-name".to_string(),
            "sntrup761x25519-sha512".to_string(),
            "curve25519-sha256".to_string(),
        ]));
        target.ssh_host_keys = Some(Finding::observed(vec![
            "ssh-ed25519".to_string(),
            "ssh-mldsa65@example.org".to_string(),
        ]));
        let document = cbom(&report(vec![target]), SERIAL, TIME);
        assert_valid(&document);

        let fake = properties_of(
            &document,
            "algorithm:key-exchange:totally-fake-mlkem1024-name",
        );
        assert_eq!(fake["primitive"], "unknown");
        assert!(fake.get("nistQuantumSecurityLevel").is_none(), "{fake}");
        assert!(fake.get("parameterSetIdentifier").is_none(), "{fake}");

        // Recognised post-quantum but not a NIST standard: no category is claimed.
        let sntrup = properties_of(&document, "algorithm:key-exchange:sntrup761x25519-sha512");
        assert_eq!(sntrup["primitive"], "combiner");
        assert!(sntrup.get("nistQuantumSecurityLevel").is_none(), "{sntrup}");

        let classical = properties_of(&document, "algorithm:key-exchange:curve25519-sha256");
        assert_eq!(classical["nistQuantumSecurityLevel"], 0);
        assert_eq!(
            properties_of(&document, "algorithm:signature:ssh-ed25519")["nistQuantumSecurityLevel"],
            0
        );

        // An unfamiliar host key type is neither called safe nor unsafe.
        let unknown = properties_of(&document, "algorithm:signature:ssh-mldsa65@example.org");
        assert!(
            unknown.get("nistQuantumSecurityLevel").is_none(),
            "{unknown}"
        );
    }

    #[test]
    fn a_name_used_as_two_kinds_of_algorithm_gets_two_components() {
        let mut target = ssh();
        // A server that lists a host key type among its key exchanges.
        target.ssh_kex = Some(Finding::observed(vec![
            "mlkem768x25519-sha256".to_string(),
            "ssh-ed25519".to_string(),
        ]));
        let document = cbom(&report(vec![target]), SERIAL, TIME);
        assert_valid(&document);
        assert_eq!(
            properties_of(&document, "algorithm:signature:ssh-ed25519")["primitive"],
            "signature"
        );
        assert_eq!(
            properties_of(&document, "algorithm:key-exchange:ssh-ed25519")["primitive"],
            "unknown"
        );
    }

    #[test]
    fn the_note_and_the_qualifier_travel_with_the_endpoint() {
        let mut target = ssh();
        target.note =
            Some("the client; OpenSSH 9.9 and later pick this one by default".to_string());
        let document = cbom(&report(vec![target]), SERIAL, TIME);
        assert_valid(&document);
        let properties = component(&document, "protocol:ssh://git.example.com:22")["properties"]
            .as_array()
            .unwrap();
        assert!(properties
            .iter()
            .any(|property| property["name"] == "quantumkit:chosen-by"
                && property["value"].as_str().unwrap().contains("OpenSSH 9.9")));
    }
}
