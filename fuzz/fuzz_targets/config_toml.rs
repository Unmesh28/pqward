#![no_main]

use libfuzzer_sys::fuzz_target;

// A configuration file is written by an operator, but a typo must never panic.
fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = pqward_proxy::ProxyConfig::from_toml(text);
    }
});
