#![no_main]

use libfuzzer_sys::fuzz_target;
use qk_ask::suggestion;

// The reply comes from a language model, which may say anything. Whatever it
// says: no panic, and a suggestion that is accepted uses only words the person
// typed, as plain values, for one of the commands the helper may suggest.
fuzz_target!(|data: &[u8]| {
    // The first line is the person's sentence; the rest is the model's reply.
    let Some(split) = data.iter().position(|byte| *byte == b'\n') else {
        return;
    };
    let Ok(sentence) = std::str::from_utf8(&data[..split]) else {
        return;
    };
    let reply = &data[split + 1..];
    let Ok(accepted) = suggestion(reply, sentence) else {
        return;
    };
    let said = sentence.to_lowercase();
    let first = accepted.args.first().map(String::as_str);
    assert!(matches!(first, Some("scan" | "proxy" | "doctor" | "pki")));
    assert_eq!(accepted.changes_something, matches!(first, Some("proxy" | "pki")));
    for arg in &accepted.args {
        assert!(!arg.chars().any(|c| c.is_control() || c.is_whitespace()));
        assert!(arg.len() <= 300);
    }
    // Every value that is not one of the command's own fixed words appears in
    // what the person typed. (Whole-word matching is tested elsewhere; this is
    // the weaker property that holds for any input.)
    let fixed = [
        "scan", "proxy", "doctor", "pki", "init", "issue", "--to", "--dev-cert", "--cert",
        "--key", "--dir", "--name", "--out", "--client",
    ];
    for arg in accepted.args.iter().filter(|arg| !fixed.contains(&arg.as_str())) {
        let value = arg.to_lowercase();
        let value = value.strip_prefix("ssh://").unwrap_or(&value);
        if let Some(address) = value.strip_prefix("http://") {
            // `http://<host>:<port>`: the port is the person's; the host is the
            // person's or the default.
            let (host, port) = address.rsplit_once(':').unwrap_or((address, ""));
            assert!(said.contains(port), "{arg}");
            let host = host.trim_start_matches('[').trim_end_matches(']');
            assert!(host == "127.0.0.1" || said.contains(host), "{arg}");
        } else {
            assert!(said.contains(value) || sentence.to_lowercase().contains(arg.to_lowercase().as_str()), "{arg}");
        }
    }
});
