#![no_main]

use libfuzzer_sys::fuzz_target;

// The key-exchange offer of an SSH server we do not trust.
fuzz_target!(|data: &[u8]| {
    if let Some((kex, host_keys)) = pqward_scan::fuzzing::ssh_kexinit(data) {
        for name in kex.iter().chain(&host_keys) {
            assert!(!name.is_empty() && name.len() <= 64);
            assert!(name.bytes().all(|byte| byte.is_ascii_graphic()));
        }
    }
});
