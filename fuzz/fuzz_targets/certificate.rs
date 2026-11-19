#![no_main]

use libfuzzer_sys::fuzz_target;

// Certificates are sent by servers we do not trust and parsed before any trust decision.
fuzz_target!(|data: &[u8]| {
    let _ = pqward_scan::inspect(data);
    let _ = pqward_scan::fuzzing::chain_is_post_quantum(data);
    let _ = pqward_proxy::spki_pin(data);
});
