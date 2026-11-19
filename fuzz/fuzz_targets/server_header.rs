#![no_main]

use libfuzzer_sys::fuzz_target;

// The reply to the scan's HEAD request comes from a server we do not trust.
fuzz_target!(|data: &[u8]| {
    if let Some(value) = pqward_scan::fuzzing::server_header(data) {
        assert!(value.len() <= 100);
        assert!(value.bytes().all(|byte| (0x20..=0x7e).contains(&byte)));
    }
});
