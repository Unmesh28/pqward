#![no_main]

use libfuzzer_sys::fuzz_target;

// Bytes from a client, parsed and rewritten exactly as the proxy does before it
// forwards a request. The checks are in `qk_proxy::fuzzing`.
fuzz_target!(|data: &[u8]| {
    qk_proxy::fuzzing::request(data);
});
