// Helpers outside #[test] functions unwrap too; a failure there should fail the test.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::atomic::{AtomicU32, Ordering};

use assert_cmd::Command;
use qk_testpeer::{spawn, Spec};
use serde_json::{json, Value};

const KAFKA: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/cbomkit/kafka-cbom.json"
);

/// A fresh empty directory for one test.
fn workdir() -> PathBuf {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let dir = std::env::temp_dir().join(format!(
        "qk-cbom-merge-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn quantumkit(args: &[&str]) -> Output {
    Command::cargo_bin("quantumkit")
        .unwrap()
        .args(args)
        .output()
        .unwrap()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn write(dir: &Path, name: &str, document: &Value) -> String {
    let path = dir.join(name);
    std::fs::write(&path, serde_json::to_vec_pretty(document).unwrap()).unwrap();
    path.to_string_lossy().into_owned()
}

/// Merge, expecting success, and return the merged document.
fn merge(files: &[&str]) -> Value {
    let mut args = vec!["cbom", "merge"];
    args.extend_from_slice(files);
    let out = quantumkit(&args);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    serde_json::from_slice(&out.stdout).unwrap()
}

/// Merge, expecting a refusal: exit 64, nothing on standard output, no output file.
fn refused(files: &[&str]) -> String {
    let dir = workdir();
    let out_path = dir.join("merged.json");
    let mut args = vec!["cbom", "merge"];
    args.extend_from_slice(files);
    args.extend_from_slice(&["--out", out_path.to_str().unwrap()]);
    let out = quantumkit(&args);
    assert_eq!(out.status.code(), Some(64), "{}", stderr(&out));
    assert!(out.stdout.is_empty());
    assert!(!out_path.exists(), "an output file was written");
    stderr(&out)
}

/// The official CycloneDX 1.6 schema, with its references to two sibling files
/// (SPDX licence identifiers and signatures) opened up.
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
    let mut schema: Value =
        serde_json::from_str(include_str!("fixtures/cyclonedx/bom-1.6.schema.json")).unwrap();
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
    assert!(errors.is_empty(), "{errors:#?}");
}

fn components(document: &Value) -> &Vec<Value> {
    document["components"].as_array().unwrap()
}

fn with_ref<'a>(document: &'a Value, reference: &str) -> Vec<&'a Value> {
    components(document)
        .iter()
        .filter(|component| component["bom-ref"] == reference)
        .collect()
}

fn depends_on(document: &Value, reference: &str) -> Vec<String> {
    document["dependencies"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|entry| entry["ref"] == reference)
        .flat_map(|entry| entry["dependsOn"].as_array().cloned().unwrap_or_default())
        .map(|value| value.as_str().unwrap().to_string())
        .collect()
}

/// A minimal valid inventory with the given components.
fn inventory(serial: u8, parts: Value) -> Value {
    json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": format!("urn:uuid:00000000-0000-4000-8000-0000000000{serial:02x}"),
        "version": 1,
        "metadata": { "timestamp": "2026-11-18T12:00:00Z" },
        "components": parts,
    })
}

fn algorithm(reference: &str, name: &str) -> Value {
    json!({
        "type": "cryptographic-asset",
        "bom-ref": reference,
        "name": name,
        "cryptoProperties": { "assetType": "algorithm" },
    })
}

/// Scan an in-process server with the real binary and keep its inventory.
async fn scan_to_file(dir: &Path, name: &str) -> (String, String) {
    let peer = spawn(Spec::default()).await;
    let target = format!("127.0.0.1:{}", peer.addr.port());
    let for_scan = target.clone();
    let out = tokio::task::spawn_blocking(move || {
        quantumkit(&["scan", "--timeout", "2", "--cbom", &for_scan])
    })
    .await
    .unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let path = dir.join(name);
    std::fs::write(&path, &out.stdout).unwrap();
    (path.to_string_lossy().into_owned(), target)
}

#[tokio::test(flavor = "multi_thread")]
async fn two_scans_merge_into_one_valid_inventory() {
    let dir = workdir();
    let (first, first_target) = scan_to_file(&dir, "first.json").await;
    let (second, second_target) = scan_to_file(&dir, "second.json").await;
    let inputs: Vec<Value> = [&first, &second]
        .iter()
        .map(|path| serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap())
        .collect();

    let merged = merge(&[&first, &second]);
    assert_valid(&merged);
    assert_eq!(merged["bomFormat"], "CycloneDX");
    assert_eq!(merged["specVersion"], "1.6");

    // Both endpoints, and the key exchange they share listed once.
    assert_eq!(
        with_ref(&merged, &format!("protocol:{first_target}")).len(),
        1
    );
    assert_eq!(
        with_ref(&merged, &format!("protocol:{second_target}")).len(),
        1
    );
    let shared = "algorithm:key-exchange:X25519MLKEM768";
    assert_eq!(with_ref(&merged, shared).len(), 1);
    for target in [&first_target, &second_target] {
        assert!(
            depends_on(&merged, &format!("protocol:{target}")).contains(&shared.to_string()),
            "{merged:#}"
        );
    }
    // No reference appears twice.
    let mut refs: Vec<&str> = components(&merged)
        .iter()
        .filter_map(|component| component["bom-ref"].as_str())
        .collect();
    let total = refs.len();
    refs.sort_unstable();
    refs.dedup();
    assert_eq!(refs.len(), total);

    // It is a new document that says what it was made from.
    let serial = merged["serialNumber"].as_str().unwrap();
    assert!(serial.starts_with("urn:uuid:"));
    for input in &inputs {
        assert_ne!(merged["serialNumber"], input["serialNumber"]);
        let link = format!(
            "urn:cdx:{}/1",
            input["serialNumber"]
                .as_str()
                .unwrap()
                .trim_start_matches("urn:uuid:")
        );
        let linked = merged["externalReferences"]
            .as_array()
            .unwrap()
            .iter()
            .any(|reference| reference["type"] == "bom" && reference["url"] == link.as_str());
        assert!(linked, "{merged:#}");
    }
    let tools = merged["metadata"]["tools"]["components"]
        .as_array()
        .unwrap();
    assert_eq!(tools.len(), 1, "the same tool made both: {tools:?}");
    assert_eq!(tools[0]["name"], "quantumkit");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_source_code_inventory_from_cbomkit_merges_with_a_scan_and_keeps_its_evidence() {
    let dir = workdir();
    let (scan, target) = scan_to_file(&dir, "scan.json").await;
    let kafka: Value = serde_json::from_slice(&std::fs::read(KAFKA).unwrap()).unwrap();
    assert_valid(&kafka);

    let merged = merge(&[KAFKA, &scan]);
    assert_valid(&merged);

    // Everything CBOMkit found is there, unchanged, evidence included.
    for component in components(&kafka) {
        let reference = component["bom-ref"].as_str().unwrap();
        assert_eq!(with_ref(&merged, reference), vec![component], "{reference}");
    }
    let sha256 = components(&merged)
        .iter()
        .find(|component| component["name"] == "SHA256")
        .unwrap();
    assert!(sha256["evidence"]["occurrences"][0]["location"]
        .as_str()
        .unwrap()
        .ends_with("CommonNameLoggingTrustManagerFactoryWrapper.java"));
    for entry in kafka["dependencies"].as_array().unwrap() {
        let reference = entry["ref"].as_str().unwrap();
        let expected: Vec<String> = entry["dependsOn"]
            .as_array()
            .unwrap()
            .iter()
            .map(|value| value.as_str().unwrap().to_string())
            .collect();
        assert_eq!(depends_on(&merged, reference), expected);
    }
    // And so is what the scan saw on the network.
    assert_eq!(with_ref(&merged, &format!("protocol:{target}")).len(), 1);
    assert_eq!(
        components(&merged).len(),
        components(&kafka).len()
            + components(&serde_json::from_slice(&std::fs::read(&scan).unwrap()).unwrap()).len()
    );

    // Where the source inventory came from is not lost.
    let sources: Vec<&str> = merged["metadata"]["properties"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|property| property["name"] == "quantumkit:merged-from")
        .map(|property| property["value"].as_str().unwrap())
        .collect();
    assert_eq!(sources.len(), 2, "{sources:?}");
    assert!(sources[0].starts_with("kafka-cbom.json"), "{sources:?}");
    assert!(
        sources[0].contains("gitUrl=https://github.com/apache/kafka"),
        "{sources:?}"
    );
    assert!(sources[0].contains("commit=f20f299"), "{sources:?}");
}

#[test]
fn the_same_inventory_twice_adds_nothing() {
    let kafka: Value = serde_json::from_slice(&std::fs::read(KAFKA).unwrap()).unwrap();
    let merged = merge(&[KAFKA, KAFKA]);
    assert_valid(&merged);
    assert_eq!(components(&merged).len(), components(&kafka).len());
    assert_eq!(
        merged["dependencies"].as_array().unwrap().len(),
        kafka["dependencies"].as_array().unwrap().len()
    );
}

#[test]
fn out_writes_a_file_and_prints_nothing() {
    let dir = workdir();
    let out_path = dir.join("merged.json");
    let out = quantumkit(&[
        "cbom",
        "merge",
        KAFKA,
        KAFKA,
        "--out",
        out_path.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(out.stdout.is_empty());
    let merged: Value = serde_json::from_slice(&std::fs::read(&out_path).unwrap()).unwrap();
    assert_valid(&merged);
}

#[test]
fn one_reference_with_two_meanings_is_an_error_that_names_it() {
    let dir = workdir();
    let first = write(
        &dir,
        "first.json",
        &inventory(1, json!([algorithm("alg-1", "AES-256-GCM")])),
    );
    let second = write(
        &dir,
        "second.json",
        &inventory(2, json!([algorithm("alg-1", "RSA-2048")])),
    );
    let said = refused(&[&first, &second]);
    assert!(said.contains("alg-1"), "{said}");
    assert!(said.contains("first.json"), "{said}");
    assert!(said.contains("second.json"), "{said}");
}

#[test]
fn a_reference_reused_inside_a_nested_component_is_an_error() {
    let dir = workdir();
    let first = write(
        &dir,
        "first.json",
        &inventory(1, json!([algorithm("alg-1", "AES-256-GCM")])),
    );
    let mut library = json!({ "type": "library", "bom-ref": "lib", "name": "crypto-lib" });
    library["components"] = json!([algorithm("alg-1", "RSA-2048")]);
    let second = write(&dir, "second.json", &inventory(2, json!([library])));
    let said = refused(&[&first, &second]);
    assert!(said.contains("alg-1"), "{said}");
}

#[test]
fn a_reference_shared_by_a_component_and_a_service_is_an_error() {
    let dir = workdir();
    let first = write(
        &dir,
        "first.json",
        &inventory(1, json!([algorithm("thing", "AES-256-GCM")])),
    );
    let mut with_service = inventory(2, json!([]));
    with_service["services"] = json!([{ "bom-ref": "thing", "name": "signing-service" }]);
    let second = write(&dir, "second.json", &with_service);
    let said = refused(&[&first, &second]);
    assert!(said.contains("thing"), "{said}");
}

#[test]
fn dependencies_on_the_same_thing_are_joined() {
    let dir = workdir();
    let parts = json!([
        algorithm("a", "A"),
        algorithm("b", "B"),
        algorithm("c", "C")
    ]);
    let mut first = inventory(1, parts.clone());
    first["dependencies"] = json!([{ "ref": "a", "dependsOn": ["b"] }]);
    let mut second = inventory(2, parts);
    second["dependencies"] = json!([
        { "ref": "a", "dependsOn": ["b", "c"], "provides": ["c"] },
        { "ref": "b" }
    ]);
    let merged = merge(&[
        &write(&dir, "first.json", &first),
        &write(&dir, "second.json", &second),
    ]);
    assert_valid(&merged);
    assert_eq!(depends_on(&merged, "a"), ["b", "c"]);
    let entries = merged["dependencies"].as_array().unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0]["provides"], json!(["c"]));
    assert_eq!(components(&merged).len(), 3);
}

#[test]
fn services_and_the_thing_an_inventory_describes_are_kept() {
    let dir = workdir();
    let mut first = inventory(1, json!([algorithm("a", "A")]));
    first["metadata"]["component"] =
        json!({ "type": "application", "bom-ref": "app", "name": "billing", "version": "3.1" });
    first["services"] = json!([{ "bom-ref": "svc", "name": "signing-service" }]);
    let second = inventory(2, json!([algorithm("b", "B")]));
    let merged = merge(&[
        &write(&dir, "first.json", &first),
        &write(&dir, "second.json", &second),
    ]);
    assert_valid(&merged);
    assert_eq!(with_ref(&merged, "app")[0]["name"], "billing");
    assert_eq!(merged["services"][0]["name"], "signing-service");
    assert!(merged["metadata"].get("component").is_none());
}

#[test]
fn the_tools_that_made_each_inventory_are_listed() {
    let dir = workdir();
    // The older list form, and the current form with a component and a service.
    let mut first = inventory(1, json!([algorithm("a", "A")]));
    first["metadata"]["tools"] =
        json!([{ "vendor": "Example", "name": "old-scanner", "version": "1.0" }]);
    let mut second = inventory(2, json!([algorithm("b", "B")]));
    second["metadata"]["tools"] = json!({
        "components": [{ "type": "application", "name": "new-scanner", "version": "2.0" }],
        "services": [{ "name": "scan-service" }],
    });
    let merged = merge(&[
        &write(&dir, "first.json", &first),
        &write(&dir, "second.json", &second),
    ]);
    assert_valid(&merged);
    let names: Vec<&str> = merged["metadata"]["tools"]["components"]
        .as_array()
        .unwrap()
        .iter()
        .map(|tool| tool["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["quantumkit", "old-scanner", "new-scanner"]);
    assert_eq!(
        merged["metadata"]["tools"]["services"][0]["name"],
        "scan-service"
    );
}

#[test]
fn sections_that_are_not_carried_over_are_named() {
    let dir = workdir();
    let mut first = inventory(1, json!([algorithm("a", "A")]));
    first["vulnerabilities"] = json!([{ "id": "CVE-2026-0001" }]);
    let first = write(&dir, "first.json", &first);
    let second = write(
        &dir,
        "second.json",
        &inventory(2, json!([algorithm("b", "B")])),
    );
    let out = quantumkit(&["cbom", "merge", &first, &second]);
    assert_eq!(out.status.code(), Some(0));
    let said = stderr(&out);
    assert!(said.contains("vulnerabilities"), "{said}");
    assert!(said.contains("first.json"), "{said}");
    let merged: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(merged.get("vulnerabilities").is_none());
    assert_valid(&merged);
}

#[test]
fn a_file_that_is_not_json_is_refused() {
    let dir = workdir();
    let bad = dir.join("notes.json");
    std::fs::write(&bad, "these are my notes").unwrap();
    let said = refused(&[KAFKA, bad.to_str().unwrap()]);
    assert!(said.contains("notes.json"), "{said}");
    assert!(said.contains("not JSON"), "{said}");
}

#[test]
fn json_that_is_not_cyclonedx_is_refused() {
    let dir = workdir();
    for (name, document) in [
        (
            "spdx.json",
            json!({ "spdxVersion": "SPDX-2.3", "packages": [] }),
        ),
        ("list.json", json!([1, 2, 3])),
        ("text.json", json!("CycloneDX")),
        (
            "lookalike.json",
            json!({ "bomFormat": "cyclonedx", "specVersion": "1.6" }),
        ),
    ] {
        let path = write(&dir, name, &document);
        let said = refused(&[KAFKA, &path]);
        assert!(said.contains(name), "{said}");
        assert!(said.contains("not a CycloneDX"), "{said}");
    }
}

#[test]
fn another_version_of_the_format_is_refused() {
    let dir = workdir();
    for version in ["1.5", "1.7", "2.0", ""] {
        let mut document = inventory(1, json!([]));
        document["specVersion"] = json!(version);
        let path = write(&dir, "other-version.json", &document);
        let said = refused(&[KAFKA, &path]);
        assert!(said.contains("other-version.json"), "{said}");
        assert!(said.contains("1.6"), "{said}");
    }
}

#[test]
fn a_file_over_64_mib_is_refused_without_being_read_in() {
    let dir = workdir();
    let big = dir.join("big.json");
    let file = std::fs::File::create(&big).unwrap();
    // Sparse: 70 MiB long without writing 70 MiB.
    file.set_len(70 * 1024 * 1024).unwrap();
    drop(file);
    let said = refused(&[KAFKA, big.to_str().unwrap()]);
    assert!(said.contains("big.json"), "{said}");
    assert!(said.contains("64 MiB"), "{said}");
}

#[test]
fn a_missing_file_is_refused() {
    let said = refused(&[KAFKA, "/nonexistent/inventory.json"]);
    assert!(said.contains("/nonexistent/inventory.json"), "{said}");
}

#[test]
fn parts_of_the_wrong_shape_are_refused() {
    let dir = workdir();
    let mut not_a_list = inventory(1, json!([]));
    not_a_list["components"] = json!({ "a": 1 });
    let mut not_an_object = inventory(1, json!([]));
    not_an_object["components"] = json!(["AES"]);
    let mut bad_ref = inventory(1, json!([]));
    bad_ref["components"] = json!([{ "type": "library", "name": "x", "bom-ref": 7 }]);
    let mut bad_dependency = inventory(1, json!([]));
    bad_dependency["dependencies"] = json!([{ "dependsOn": ["a"] }]);
    let mut bad_depends_on = inventory(1, json!([]));
    bad_depends_on["dependencies"] = json!([{ "ref": "a", "dependsOn": "b" }]);

    for (name, document, word) in [
        ("not-a-list.json", not_a_list, "components"),
        ("not-an-object.json", not_an_object, "components"),
        ("bad-ref.json", bad_ref, "bom-ref"),
        ("bad-dependency.json", bad_dependency, "dependencies"),
        ("bad-depends-on.json", bad_depends_on, "dependsOn"),
    ] {
        let path = write(&dir, name, &document);
        let said = refused(&[KAFKA, &path]);
        assert!(said.contains(name), "{said}");
        assert!(said.contains(word), "{said}");
    }
}

#[test]
fn deeply_nested_json_is_refused_not_a_crash() {
    let dir = workdir();
    let deep = dir.join("deep.json");
    std::fs::write(&deep, "[".repeat(100_000)).unwrap();
    let said = refused(&[KAFKA, deep.to_str().unwrap()]);
    assert!(said.contains("deep.json"), "{said}");
}

#[test]
fn merging_needs_two_files() {
    let none = quantumkit(&["cbom", "merge"]);
    assert_eq!(none.status.code(), Some(64));
    let one = quantumkit(&["cbom", "merge", KAFKA]);
    assert_eq!(one.status.code(), Some(64));
    assert!(one.stdout.is_empty());
}
