#![no_main]

use libfuzzer_sys::fuzz_target;

// Targets come from the command line and from list files.
fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        if let Ok(target) = pqward_scan::Target::parse(text) {
            // Whatever parses must print and parse back to the same thing.
            assert_eq!(pqward_scan::Target::parse(&target.to_string()).as_ref(), Ok(&target));
        }
        let _ = pqward_scan::parse_list(text);
    }
});
