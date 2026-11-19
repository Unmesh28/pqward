#![no_main]

use libfuzzer_sys::fuzz_target;

// `doctor` reads this text from whatever answers on the admin port.
fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = pqward_proxy::parse_snapshot(text);
    }
});
