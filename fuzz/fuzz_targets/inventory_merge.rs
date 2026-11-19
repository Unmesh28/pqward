#![no_main]

use libfuzzer_sys::fuzz_target;
use pqward_core::{merge_inventories, parse_inventory};

const SERIAL: &str = "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79";
const TIME: &str = "2026-11-18T12:00:00Z";
/// A small well-formed inventory to merge the input with.
const OTHER: &[u8] = br#"{"bomFormat":"CycloneDX","specVersion":"1.6",
"serialNumber":"urn:uuid:00000000-0000-4000-8000-000000000001","version":1,
"metadata":{"tools":[{"name":"t","version":"1"}],"component":{"type":"application","bom-ref":"app","name":"a"}},
"components":[{"type":"library","bom-ref":"a","name":"a","components":[{"type":"library","bom-ref":"b","name":"b"}]}],
"services":[{"bom-ref":"s","name":"s"}],
"dependencies":[{"ref":"a","dependsOn":["b"],"provides":["s"]}]}"#;

// `cbom merge` reads files made by other tools. Whatever is in them, parsing and
// merging return a result or an error, and a result is a CycloneDX document.
fuzz_target!(|data: &[u8]| {
    let Ok(input) = parse_inventory("input.json", data) else {
        return;
    };
    let Ok(other) = parse_inventory("other.json", OTHER) else {
        return;
    };
    for sources in [
        vec![input.clone(), other.clone()],
        vec![other, input.clone()],
        vec![input.clone(), input],
    ] {
        if let Ok(merged) = merge_inventories(&sources, "0.0.0", SERIAL, TIME) {
            assert_eq!(merged.document["bomFormat"], "CycloneDX");
            assert!(merged.document["components"].is_array());
            // And it can be read back and merged again.
            let text = merged.document.to_string();
            assert!(parse_inventory("merged.json", text.as_bytes()).is_ok());
        }
    }
});
