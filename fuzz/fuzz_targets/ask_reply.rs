#![no_main]

use libfuzzer_sys::fuzz_target;
use pqward_ask::{suggestion, Refusal};

// The reply comes from a language model, which may say anything. Whatever it
// says: no panic; a suggestion that is accepted is for one of the commands the
// helper may suggest and is built only from what the person typed, in their
// spelling; and a refusal repeats nothing the model wrote.
fuzz_target!(|data: &[u8]| {
    // The first line is the person's sentence; the rest is the model's reply.
    let Some(split) = data.iter().position(|byte| *byte == b'\n') else {
        return;
    };
    let Ok(sentence) = std::str::from_utf8(&data[..split]) else {
        return;
    };
    let reply = &data[split + 1..];
    let accepted = match suggestion(reply, sentence) {
        Ok(accepted) => accepted,
        Err(Refusal::NotInYourWords(kind)) => {
            // A fixed phrase, not a value.
            assert!(kind.starts_with("a ") && kind.len() < 30);
            return;
        }
        Err(_) => return,
    };
    let first = accepted.args.first().map(String::as_str);
    assert!(matches!(first, Some("scan" | "proxy" | "doctor" | "pki")));
    assert_eq!(accepted.changes_something, matches!(first, Some("proxy" | "pki")));
    let fixed = [
        "scan", "proxy", "doctor", "pki", "init", "issue", "--to", "--dev-cert", "--cert",
        "--key", "--dir", "--name", "--out", "--client",
    ];
    for arg in accepted.args.iter().filter(|arg| !fixed.contains(&arg.as_str())) {
        // Plain ASCII, one word.
        assert!(arg.is_ascii() && arg.len() <= 300, "{arg}");
        assert!(!arg.chars().any(|c| c.is_control() || c.is_whitespace()), "{arg}");
        assert!(!arg.starts_with('-'), "{arg}");
        // Exactly as the person typed it (their letter case), apart from the
        // scheme the command adds and the address the proxy forms are built with.
        let typed = |part: &str| sentence.contains(part);
        if let Some(address) = arg.strip_prefix("http://") {
            let (host, port) = address.rsplit_once(':').unwrap_or((address, ""));
            assert!(typed(port), "{arg}");
            let host = host.trim_start_matches('[').trim_end_matches(']');
            assert!(host == "127.0.0.1" || typed(host), "{arg}");
        } else {
            assert!(typed(arg) || arg.strip_prefix("ssh://").is_some_and(typed), "{arg}");
        }
    }
});
