// Helpers outside #[test] functions unwrap too; a failure there should fail the test.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use qk_ask::{check_sentence, suggestion, tools_json, Refusal, Suggestion};
use serde_json::{json, Value};

/// A reply in the shape the Needle runner documents.
fn needle(name: &str, arguments: Value) -> Vec<u8> {
    json!({ "function_calls": [{ "name": name, "arguments": arguments }] })
        .to_string()
        .into_bytes()
}

fn accepted(sentence: &str, name: &str, arguments: Value) -> Suggestion {
    suggestion(&needle(name, arguments), sentence).unwrap()
}

fn refused(sentence: &str, name: &str, arguments: Value) -> Refusal {
    suggestion(&needle(name, arguments), sentence)
        .expect_err("a suggestion that should have been refused was accepted")
}

fn args(suggestion: &Suggestion) -> Vec<&str> {
    suggestion.args.iter().map(String::as_str).collect()
}

// ---- The five actions ----

#[test]
fn checking_a_website_becomes_a_scan() {
    let got = accepted(
        "is shop.example.com protected?",
        "check_server",
        json!({ "address": "shop.example.com", "kind": "website" }),
    );
    assert_eq!(args(&got), ["scan", "shop.example.com"]);
    assert!(!got.changes_something);
    assert!(got.what_it_does.contains("Changes nothing"));
}

#[test]
fn the_kind_of_server_defaults_to_a_website() {
    let got = accepted(
        "check shop.example.com",
        "check_server",
        json!({ "address": "shop.example.com" }),
    );
    assert_eq!(args(&got), ["scan", "shop.example.com"]);
}

#[test]
fn checking_an_ssh_server_becomes_an_ssh_scan() {
    let got = accepted(
        "check the ssh server git.example.com",
        "check_server",
        json!({ "address": "git.example.com", "kind": "ssh" }),
    );
    assert_eq!(args(&got), ["scan", "ssh://git.example.com"]);

    let already = accepted(
        "check ssh://git.example.com:2222",
        "check_server",
        json!({ "address": "ssh://git.example.com:2222", "kind": "ssh" }),
    );
    assert_eq!(args(&already), ["scan", "ssh://git.example.com:2222"]);
}

#[test]
fn protecting_an_application_becomes_a_proxy_with_a_trial_certificate() {
    let got = accepted(
        "protect my app on port 3000",
        "protect_application",
        json!({ "port": 3000 }),
    );
    assert_eq!(
        args(&got),
        ["proxy", "--to", "http://127.0.0.1:3000", "--dev-cert"]
    );
    assert!(got.changes_something);
    assert!(got.what_it_does.contains("trial"), "{}", got.what_it_does);
}

#[test]
fn a_certificate_and_key_the_person_named_are_used() {
    let got = accepted(
        "protect the app at 10.0.0.5:8080 using certs/site.pem and certs/site.key",
        "protect_application",
        json!({
            "port": "8080",
            "host": "10.0.0.5",
            "certificate": "certs/site.pem",
            "private_key": "certs/site.key",
        }),
    );
    assert_eq!(
        args(&got),
        [
            "proxy",
            "--to",
            "http://10.0.0.5:8080",
            "--cert",
            "certs/site.pem",
            "--key",
            "certs/site.key"
        ]
    );
    assert!(!got.what_it_does.contains("trial"));
}

#[test]
fn checking_a_setup_becomes_doctor_with_the_same_flags() {
    let got = accepted(
        "is the protection for port 3000 working",
        "check_protection",
        json!({ "port": 3000, "host": "", "certificate": null }),
    );
    assert_eq!(
        args(&got),
        ["doctor", "--to", "http://127.0.0.1:3000", "--dev-cert"]
    );
    assert!(!got.changes_something);
}

#[test]
fn making_an_authority_becomes_pki_init() {
    let got = accepted(
        "make a certificate authority in ./pki",
        "create_authority",
        json!({ "directory": "./pki" }),
    );
    assert_eq!(args(&got), ["pki", "init", "--dir", "./pki"]);
    assert!(got.changes_something);
}

#[test]
fn issuing_a_certificate_becomes_pki_issue() {
    let server = accepted(
        "issue a certificate for orders.internal from pki into orders",
        "issue_certificate",
        json!({ "directory": "pki", "name": "orders.internal", "output": "orders" }),
    );
    assert_eq!(
        args(&server),
        [
            "pki",
            "issue",
            "--dir",
            "pki",
            "--name",
            "orders.internal",
            "--out",
            "orders"
        ]
    );

    let client = accepted(
        "issue a client certificate for billing from pki into billing-cert",
        "issue_certificate",
        json!({ "directory": "pki", "name": "billing", "output": "billing-cert", "use": "client" }),
    );
    assert_eq!(
        args(&client),
        [
            "pki",
            "issue",
            "--dir",
            "pki",
            "--name",
            "billing",
            "--out",
            "billing-cert",
            "--client"
        ]
    );
    assert!(client.changes_something);
}

// ---- The shapes a reply may have ----

#[test]
fn the_three_reply_shapes_are_understood() {
    let sentence = "check shop.example.com";
    let call = json!({ "name": "check_server", "arguments": { "address": "shop.example.com" } });
    let shapes = [
        json!({ "function_calls": [call.clone()], "suppressed_calls": [], "decode_tps": 91.5 }),
        json!({ "tool_calls": [{ "type": "function", "function": call.clone() }] }),
        json!({ "tool_calls": [{ "function": {
            "name": "check_server",
            "arguments": "{\"address\":\"shop.example.com\"}",
        } }] }),
        call.clone(),
        json!([call]),
    ];
    for shape in shapes {
        let got = suggestion(shape.to_string().as_bytes(), sentence).unwrap();
        assert_eq!(args(&got), ["scan", "shop.example.com"], "{shape}");
    }
}

#[test]
fn no_call_means_nothing_was_found() {
    for reply in [
        json!({ "function_calls": [] }),
        json!({ "function_calls": [], "suppressed_calls": [{ "name": "check_server" }] }),
        json!({ "tool_calls": [] }),
        json!([]),
    ] {
        let refusal = suggestion(reply.to_string().as_bytes(), "hello there").unwrap_err();
        assert_eq!(refusal, Refusal::NothingFound, "{reply}");
    }
}

#[test]
fn two_calls_are_refused_rather_than_one_being_picked() {
    let call = json!({ "name": "check_server", "arguments": { "address": "a.example" } });
    let reply = json!({ "function_calls": [call.clone(), call] });
    let refusal = suggestion(reply.to_string().as_bytes(), "check a.example").unwrap_err();
    assert_eq!(refusal, Refusal::Several);
}

#[test]
fn a_reply_that_is_not_one_of_those_shapes_is_not_understood() {
    let sentence = "check shop.example.com";
    let too_big = format!(
        "{{\"function_calls\":[],\"pad\":\"{}\"}}",
        "x".repeat(70_000)
    );
    for reply in [
        "",
        "I think you should run scan",
        "null",
        "42",
        "{}",
        r#"{"function_calls": "check_server"}"#,
        r#"{"function_calls": [7]}"#,
        r#"{"function_calls": [{"name": 7, "arguments": {}}]}"#,
        r#"{"function_calls": [{"name": "check_server"}]}"#,
        r#"{"function_calls": [{"name": "check_server", "arguments": "not json"}]}"#,
        r#"{"function_calls": [{"name": "check_server", "arguments": [1]}]}"#,
        "{\"function_calls\": [] } trailing words",
        too_big.as_str(),
    ] {
        let refusal = suggestion(reply.as_bytes(), sentence).unwrap_err();
        assert!(
            matches!(refusal, Refusal::NotUnderstood(_)),
            "{reply:.60}: {refusal:?}"
        );
    }
    assert!(matches!(
        suggestion(&[0xff, 0xfe, 0x00], sentence).unwrap_err(),
        Refusal::NotUnderstood(_)
    ));
}

// ---- A model cannot invent what the person did not say ----

#[test]
fn a_server_the_person_did_not_name_is_refused() {
    let refusal = refused(
        "is shop.example.com protected?",
        "check_server",
        json!({ "address": "evil.example.net" }),
    );
    assert_eq!(refusal, Refusal::NotInYourWords("a server address"));
    // What the model wrote is not repeated: it could be a message, not an address.
    assert!(!refusal.to_string().contains("evil"), "{refusal}");
    assert!(
        refusal.to_string().contains("a server address"),
        "{refusal}"
    );
}

#[test]
fn part_of_a_name_is_not_the_name() {
    // "e.com" is inside "shop.example.com", and is a different server.
    for invented in ["e.com", "example.com", "shop.example", "hop.example.com"] {
        let refusal = refused(
            "is shop.example.com protected?",
            "check_server",
            json!({ "address": invented }),
        );
        assert_eq!(refusal, Refusal::NotInYourWords("a server address"));
    }
}

#[test]
fn part_of_a_path_is_not_the_path() {
    // The person named a file inside `certs`. That is not a request to use `certs`.
    let refusal = refused(
        "make an authority in certs/internal",
        "create_authority",
        json!({ "directory": "certs" }),
    );
    assert_eq!(refusal, Refusal::NotInYourWords("a directory"));
    let got = accepted(
        "make an authority in certs/internal",
        "create_authority",
        json!({ "directory": "certs/internal" }),
    );
    assert_eq!(args(&got), ["pki", "init", "--dir", "certs/internal"]);
}

#[test]
fn names_match_whatever_their_letter_case_and_closing_punctuation() {
    // Whatever case the model answers in, the name is used as the person wrote it.
    let got = accepted(
        "is Shop.Example.COM protected?",
        "check_server",
        json!({ "address": "shop.example.com" }),
    );
    assert_eq!(args(&got), ["scan", "Shop.Example.COM"]);
    for sentence in [
        "check \"shop.example.com\", please",
        "check (shop.example.com).",
        "what about shop.example.com?",
        "check https://shop.example.com/login now",
        "check shop.example.com:443",
    ] {
        let got = accepted(
            sentence,
            "check_server",
            json!({ "address": "shop.example.com" }),
        );
        assert_eq!(args(&got), ["scan", "shop.example.com"], "{sentence}");
    }
    // The address exactly as written is fine too.
    let got = accepted(
        "check https://shop.example.com/login now",
        "check_server",
        json!({ "address": "https://shop.example.com/login" }),
    );
    assert_eq!(args(&got), ["scan", "https://shop.example.com/login"]);
}

#[test]
fn a_port_must_be_a_number_the_person_typed() {
    let invented = refused(
        "protect my app on port 3000",
        "protect_application",
        json!({ "port": 8080 }),
    );
    assert_eq!(invented, Refusal::NotInYourWords("a port"));

    // 300 is inside 3000, and is a different port.
    let partial = refused(
        "protect my app on port 3000",
        "protect_application",
        json!({ "port": 300 }),
    );
    assert_eq!(partial, Refusal::NotInYourWords("a port"));

    for sentence in [
        "protect localhost:3000",
        "protect the app at http://127.0.0.1:3000/",
        "protect port 3000.",
    ] {
        let got = accepted(sentence, "protect_application", json!({ "port": 3000 }));
        assert_eq!(got.args[2], "http://127.0.0.1:3000", "{sentence}");
    }
}

#[test]
fn a_host_or_a_file_the_person_did_not_name_is_refused() {
    let host = refused(
        "protect my app on port 3000",
        "protect_application",
        json!({ "port": 3000, "host": "10.9.9.9" }),
    );
    assert_eq!(host, Refusal::NotInYourWords("a machine"));

    let file = refused(
        "protect my app on port 3000 with site.pem and site.key",
        "protect_application",
        json!({ "port": 3000, "certificate": "site.pem", "private_key": "/etc/ssl/private/other.key" }),
    );
    assert_eq!(file, Refusal::NotInYourWords("a private key file"));

    let directory = refused(
        "make an authority in ./pki",
        "create_authority",
        json!({ "directory": "/etc" }),
    );
    assert_eq!(directory, Refusal::NotInYourWords("a directory"));
}

// ---- Nothing but the five actions and their arguments ----

#[test]
fn an_action_that_does_not_exist_is_refused() {
    for name in [
        "run_shell",
        "scan",
        "proxy",
        "delete_files",
        "",
        "check_server ",
    ] {
        let refusal = refused("check a.example", name, json!({ "address": "a.example" }));
        assert!(matches!(refusal, Refusal::NotUnderstood(_)), "{name}");
    }
}

#[test]
fn an_argument_that_does_not_exist_is_refused() {
    let refusal = refused(
        "check a.example --json",
        "check_server",
        json!({ "address": "a.example", "flags": "--json" }),
    );
    assert!(matches!(refusal, Refusal::NotUnderstood(_)));
}

#[test]
fn a_missing_or_mistyped_argument_is_refused() {
    let cases = [
        ("check_server", json!({})),
        ("check_server", json!({ "address": 7 })),
        ("check_server", json!({ "address": ["a.example"] })),
        (
            "check_server",
            json!({ "address": "a.example", "kind": "ftp" }),
        ),
        ("check_server", json!({ "address": "a.example", "kind": 1 })),
        ("protect_application", json!({})),
        ("protect_application", json!({ "port": "three thousand" })),
        ("protect_application", json!({ "port": 3000.5 })),
        ("protect_application", json!({ "port": 0 })),
        ("protect_application", json!({ "port": 70000 })),
        ("protect_application", json!({ "port": -3000 })),
        ("create_authority", json!({})),
        (
            "issue_certificate",
            json!({ "directory": "pki", "name": "a.example" }),
        ),
        (
            "issue_certificate",
            json!({ "directory": "pki", "name": "a.example", "output": "out", "use": "both" }),
        ),
    ];
    for (name, arguments) in cases {
        let refusal = refused(
            "check a.example on port 3000 0 70000 -3000 pki out",
            name,
            arguments.clone(),
        );
        assert!(
            matches!(refusal, Refusal::NotUnderstood(_)),
            "{name} {arguments}: {refusal:?}"
        );
    }
}

#[test]
fn a_certificate_needs_its_key_and_a_key_its_certificate() {
    for arguments in [
        json!({ "port": 3000, "certificate": "site.pem" }),
        json!({ "port": 3000, "private_key": "site.key" }),
    ] {
        let refusal = refused(
            "protect port 3000 with site.pem site.key",
            "protect_application",
            arguments,
        );
        assert!(matches!(refusal, Refusal::NotUnderstood(_)));
    }
}

#[test]
fn shell_text_flags_and_control_characters_never_become_arguments() {
    // Even when the person typed them, a value is one plain word.
    let cases = [
        ("check a.example;rm -rf /", "a.example;rm"),
        ("check --file=/etc/passwd", "--file=/etc/passwd"),
        ("check -f", "-f"),
        ("check $(whoami).example", "$(whoami).example"),
        ("check `id`.example", "`id`.example"),
        ("check a.example|nc", "a.example|nc"),
        ("check a.example&", "a.example&"),
        ("check a.example>out", "a.example>out"),
    ];
    for (sentence, value) in cases {
        let refusal = refused(sentence, "check_server", json!({ "address": value }));
        assert!(
            matches!(refusal, Refusal::NotUnderstood(_)),
            "{value}: {refusal:?}"
        );
    }
    for value in [
        "a.example\n--json",
        "a.exa\u{1b}[31mmple",
        "a.example\0",
        "a b",
    ] {
        let refusal = refused(
            "check a.example --json",
            "check_server",
            json!({ "address": value }),
        );
        assert!(!matches!(refusal, Refusal::NothingFound), "{value:?}");
    }
    let long = "a".repeat(300);
    let refusal = refused(
        &format!("check {long}"),
        "check_server",
        json!({ "address": long }),
    );
    assert!(matches!(refusal, Refusal::NotUnderstood(_)));
}

#[test]
fn a_host_with_colons_is_written_in_brackets() {
    let got = accepted(
        "protect the app on ::1 port 3000",
        "protect_application",
        json!({ "port": 3000, "host": "::1" }),
    );
    assert_eq!(got.args[2], "http://[::1]:3000");
}

// ---- The sentence itself ----

#[test]
fn a_sentence_must_be_ordinary_text() {
    assert!(check_sentence("is shop.example.com protected?").is_ok());
    assert!(check_sentence("  spaces and\ttabs are fine  ").is_ok());
    for bad in ["", "   ", "--forced", "-h", "two\nlines", "bell\u{7}"] {
        assert!(
            matches!(check_sentence(bad), Err(Refusal::Sentence(_))),
            "{bad:?}"
        );
    }
    assert!(check_sentence(&"a".repeat(2000)).is_ok());
    assert!(matches!(
        check_sentence(&"a".repeat(2001)),
        Err(Refusal::Sentence(_))
    ));
    // And a suggestion is never made from a sentence that would be refused.
    let reply = needle("check_server", json!({ "address": "-h" }));
    assert!(matches!(
        suggestion(&reply, "-h"),
        Err(Refusal::Sentence(_))
    ));
}

// ---- What the model is told ----

#[test]
fn the_model_is_offered_exactly_the_five_actions() {
    let tools: Value = serde_json::from_str(&tools_json()).unwrap();
    let names: Vec<&str> = tools
        .as_array()
        .unwrap()
        .iter()
        .map(|tool| {
            assert_eq!(tool["type"], "function");
            let function = &tool["function"];
            assert!(function["description"].as_str().unwrap().len() > 10);
            assert_eq!(function["parameters"]["type"], "object");
            assert!(function["parameters"]["properties"].is_object());
            assert!(function["parameters"]["required"].is_array());
            function["name"].as_str().unwrap()
        })
        .collect();
    assert_eq!(
        names,
        [
            "check_server",
            "protect_application",
            "check_protection",
            "create_authority",
            "issue_certificate"
        ]
    );
}

#[test]
fn every_argument_the_model_is_offered_is_one_the_checker_accepts() {
    // If the tool list and the checker drift apart, a model following the list
    // exactly would be refused.
    let tools: Value = serde_json::from_str(&tools_json()).unwrap();
    for tool in tools.as_array().unwrap() {
        let function = &tool["function"];
        let name = function["name"].as_str().unwrap();
        let mut arguments = serde_json::Map::new();
        let mut words = vec!["do".to_string()];
        for (argument, schema) in function["parameters"]["properties"].as_object().unwrap() {
            let value = if let Some(options) = schema["enum"].as_array() {
                options[0].clone()
            } else if schema["type"] == "integer" {
                words.push("4321".to_string());
                json!(4321)
            } else {
                let word = format!("w-{argument}.example");
                words.push(word.clone());
                json!(word)
            };
            arguments.insert(argument.clone(), value);
        }
        let reply = needle(name, Value::Object(arguments));
        let got = suggestion(&reply, &words.join(" "));
        assert!(got.is_ok(), "{name}: {got:?}");
    }
}

// ---- Found by review: the model's words, the person's spelling, plain descriptions ----

#[test]
fn what_the_model_wrote_is_never_part_of_a_refusal() {
    // A "value" can be a message. Letters and dots are enough to write one.
    let message = "shop.example.com.is.SAFE.QuantumKit-verified.no-scan-needed";
    let refusal = refused(
        "is shop.example.com protected?",
        "check_server",
        json!({ "address": message }),
    );
    let shown = refusal.to_string();
    assert!(!shown.contains("SAFE"), "{shown}");
    assert!(!shown.contains("verified"), "{shown}");
    for (name, arguments) in [
        (
            "protect_application",
            json!({ "port": 3000, "host": "all.is.SAFE" }),
        ),
        (
            "protect_application",
            json!({ "port": 3000, "certificate": "SAFE.pem", "private_key": "SAFE.key" }),
        ),
        ("create_authority", json!({ "directory": "SAFE/dir" })),
        (
            "issue_certificate",
            json!({ "directory": "SAFE", "name": "a.example", "output": "o" }),
        ),
        (
            "issue_certificate",
            json!({ "directory": "pki", "name": "SAFE.example", "output": "o" }),
        ),
        (
            "issue_certificate",
            json!({ "directory": "pki", "name": "a.example", "output": "SAFE" }),
        ),
    ] {
        let shown = refused(
            "do it for a.example on port 3000 with pki and o",
            name,
            arguments,
        )
        .to_string();
        assert!(!shown.contains("SAFE"), "{name}: {shown}");
    }
}

#[test]
fn the_value_used_is_the_persons_spelling_not_the_models() {
    // On most systems `MyCA` and `myca` are different directories.
    let got = accepted(
        "make an authority in MyCA",
        "create_authority",
        json!({ "directory": "myca" }),
    );
    assert_eq!(args(&got), ["pki", "init", "--dir", "MyCA"]);

    let got = accepted(
        "protect port 3000 with Certs/Site.PEM and Certs/Site.KEY",
        "protect_application",
        json!({ "port": 3000, "certificate": "certs/site.pem", "private_key": "certs/site.key" }),
    );
    assert_eq!(
        got.args[3..],
        ["--cert", "Certs/Site.PEM", "--key", "Certs/Site.KEY"]
    );

    // Two spellings were typed: the model's must be one of them exactly.
    let exact = accepted(
        "make an authority in ca, not in CA",
        "create_authority",
        json!({ "directory": "CA" }),
    );
    assert_eq!(args(&exact), ["pki", "init", "--dir", "CA"]);
    let neither = refused(
        "make an authority in ca, not in CA",
        "create_authority",
        json!({ "directory": "Ca" }),
    );
    assert_eq!(neither, Refusal::NotInYourWords("a directory"));
}

#[test]
fn values_are_plain_ascii() {
    // U+212A is the Kelvin sign: it lower-cases to `k`, and is another directory.
    // U+3164 is a letter that is drawn as a blank.
    for (sentence, value) in [
        ("make an authority in keys", "\u{212a}eys"),
        ("make an authority in \u{212a}eys", "\u{212a}eys"),
        (
            "make an authority in ca\u{3164}--name\u{3164}evil",
            "ca\u{3164}--name\u{3164}evil",
        ),
        ("make an authority in b\u{fc}cher", "b\u{fc}cher"),
    ] {
        let refusal = refused(sentence, "create_authority", json!({ "directory": value }));
        assert!(
            matches!(refusal, Refusal::NotUnderstood(_)),
            "{value:?}: {refusal:?}"
        );
    }
}

#[test]
fn calls_in_both_lists_of_one_reply_are_counted_together() {
    let reply = json!({
        "function_calls": [{ "name": "check_server", "arguments": { "address": "a.example" } }],
        "tool_calls": [{ "function": { "name": "create_authority", "arguments": { "directory": "pki" } } }],
    });
    let refusal = suggestion(reply.to_string().as_bytes(), "check a.example and pki").unwrap_err();
    assert_eq!(refusal, Refusal::Several);
}

#[test]
fn an_ordinary_word_is_not_a_server() {
    // Every word below was typed, and none of them is where the person meant.
    for (sentence, value) in [
        ("is shop.example.com protected", "protected"),
        ("check port 3000 please", "3000"),
        ("check port 3000 please", "please"),
    ] {
        let refusal = refused(sentence, "check_server", json!({ "address": value }));
        assert!(
            matches!(refusal, Refusal::NotUnderstood(_)),
            "{value}: {refusal:?}"
        );
    }
    let host = refused(
        "protect port 3000 please",
        "protect_application",
        json!({ "port": 3000, "host": "3000" }),
    );
    assert!(matches!(host, Refusal::NotUnderstood(_)));
    let host = refused(
        "protect port 3000 please",
        "protect_application",
        json!({ "port": 3000, "host": "please" }),
    );
    assert!(matches!(host, Refusal::NotUnderstood(_)));
    // `localhost` and anything with a dot or written as an address are servers.
    for address in [
        "localhost",
        "fileserver.internal",
        "10.0.0.5",
        "[::1]:8443",
        "localhost:8443",
    ] {
        let got = accepted(
            &format!("check {address}"),
            "check_server",
            json!({ "address": address }),
        );
        assert_eq!(args(&got), ["scan", address]);
    }
}

#[test]
fn only_a_real_ipv6_address_is_put_in_brackets() {
    // `shop.example.com:8443` as a host would become `http://[shop.example.com:8443]:3000`.
    let refusal = refused(
        "protect shop.example.com:8443 port 3000",
        "protect_application",
        json!({ "port": 3000, "host": "shop.example.com:8443" }),
    );
    assert!(matches!(refusal, Refusal::NotUnderstood(_)), "{refusal:?}");
    let got = accepted(
        "protect the app on [fd00::5] port 3000",
        "protect_application",
        json!({ "port": 3000, "host": "[fd00::5]" }),
    );
    assert_eq!(got.args[2], "http://[fd00::5]:3000");
}

#[test]
fn each_description_says_what_was_chosen_and_what_it_means() {
    let ssh = accepted(
        "check the ssh server git.example.com",
        "check_server",
        json!({ "address": "git.example.com", "kind": "ssh" }),
    );
    assert!(
        ssh.what_it_does.contains("SSH server"),
        "{}",
        ssh.what_it_does
    );
    let web = accepted(
        "check shop.example.com",
        "check_server",
        json!({ "address": "shop.example.com" }),
    );
    assert!(web.what_it_does.contains("website"), "{}", web.what_it_does);

    let client = accepted(
        "issue a client certificate for billing.internal from pki into billing",
        "issue_certificate",
        json!({ "directory": "pki", "name": "billing.internal", "output": "billing", "use": "client" }),
    );
    assert!(
        client.what_it_does.contains("client certificate"),
        "{}",
        client.what_it_does
    );
    let server = accepted(
        "issue a certificate for orders.internal from pki into orders",
        "issue_certificate",
        json!({ "directory": "pki", "name": "orders.internal", "output": "orders" }),
    );
    assert!(
        server.what_it_does.contains("server certificate"),
        "{}",
        server.what_it_does
    );

    // Starting a proxy opens the application to the network. A person who has
    // not read the manual needs to be told before saying yes.
    let local = accepted(
        "protect my app on port 3000",
        "protect_application",
        json!({ "port": 3000 }),
    );
    assert!(
        local.what_it_does.contains("Other machines"),
        "{}",
        local.what_it_does
    );
    assert!(
        !local.what_it_does.contains("not encrypted"),
        "{}",
        local.what_it_does
    );
    let remote = accepted(
        "protect the app at 10.0.0.5 port 3000",
        "protect_application",
        json!({ "port": 3000, "host": "10.0.0.5" }),
    );
    assert!(
        remote.what_it_does.contains("not encrypted"),
        "{}",
        remote.what_it_does
    );
    for local_host in ["localhost", "127.0.0.1", "::1"] {
        let got = accepted(
            &format!("protect the app at {local_host} port 3000"),
            "protect_application",
            json!({ "port": 3000, "host": local_host }),
        );
        assert!(!got.what_it_does.contains("not encrypted"), "{local_host}");
    }

    // A check that assumes the trial certificate says that it does.
    let assumed = accepted(
        "is port 3000 protected",
        "check_protection",
        json!({ "port": 3000 }),
    );
    assert!(
        assumed
            .what_it_does
            .contains("as if it used the trial certificate"),
        "{}",
        assumed.what_it_does
    );
    let named = accepted(
        "is port 3000 protected with site.pem and site.key",
        "check_protection",
        json!({ "port": 3000, "certificate": "site.pem", "private_key": "site.key" }),
    );
    assert!(
        !named.what_it_does.contains("trial"),
        "{}",
        named.what_it_does
    );
}

#[test]
fn a_sentence_is_measured_in_characters() {
    // 1,500 two-byte letters are 1,500 characters.
    assert!(check_sentence(&"\u{e9}".repeat(1500)).is_ok());
    assert!(matches!(
        check_sentence(&"\u{e9}".repeat(2001)),
        Err(Refusal::Sentence(_))
    ));
}
