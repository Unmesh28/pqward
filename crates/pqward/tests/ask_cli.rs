// Helpers outside #[test] functions unwrap too; a failure there should fail the test.
#![allow(clippy::unwrap_used, clippy::expect_used)]
#![cfg(unix)]

//! The `ask` helper, with small scripts standing in for a language model. What
//! a real model would say is not tested here; what pqward does with whatever
//! it says is.

use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use assert_cmd::cargo::CommandCargoExt;
use pqward_testpeer::{spawn, Spec};
use serde_json::{json, Value};

/// A fresh empty directory for one test.
fn workdir() -> PathBuf {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let dir = std::env::temp_dir().join(format!(
        "pqward-ask-cli-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// An executable script in `dir`. It records its arguments, one per line, in
/// `args.txt`, copies the tools file it was given to `tools.json`, and then
/// does `then`.
fn assistant(dir: &Path, then: &str) -> String {
    let path = dir.join("assistant.sh");
    let script = format!(
        "#!/bin/sh\n\
         for a in \"$@\"; do printf '%s\\n' \"$a\"; done > '{dir}/args.txt'\n\
         tools=''; prev=''\n\
         for a in \"$@\"; do if [ \"$prev\" = --tools ]; then tools=\"$a\"; fi; prev=\"$a\"; done\n\
         printf '%s' \"$tools\" > '{dir}/tools-path.txt'\n\
         cat \"$tools\" > '{dir}/tools.json' 2>/dev/null\n\
         {then}\n",
        dir = dir.display()
    );
    std::fs::write(&path, script).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    path.to_string_lossy().into_owned()
}

/// A stand-in that answers with this call, in the shape the Needle runner documents.
fn answering(dir: &Path, name: &str, arguments: Value) -> String {
    let reply = json!({ "function_calls": [{ "name": name, "arguments": arguments }] });
    std::fs::write(dir.join("reply.json"), reply.to_string()).unwrap();
    assistant(dir, &format!("cat '{}/reply.json'", dir.display()))
}

/// Run `pqward ask` with these arguments, typing `typed` on standard input.
fn ask(args: &[&str], typed: &str) -> Output {
    let mut child = Command::cargo_bin("pqward")
        .unwrap()
        .arg("ask")
        .args(args)
        .env_remove("PQWARD_ASSISTANT")
        .env_remove("PQWARD_ASSISTANT_MODEL")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // The program may refuse the request and exit before it reads its input.
    // That is what several tests are about, and not a failure of the helper.
    match child.stdin.take().unwrap().write_all(typed.as_bytes()) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe => {}
        Err(error) => panic!("could not write to the program: {error}"),
    }
    child.wait_with_output().unwrap()
}

fn out(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn err(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// Run `ask` off the async runtime, so an in-process test server keeps serving.
async fn ask_async(args: Vec<String>, typed: &'static str) -> Output {
    tokio::task::spawn_blocking(move || {
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        ask(&args, typed)
    })
    .await
    .unwrap()
}

// ---- A suggestion that is accepted ----

#[tokio::test(flavor = "multi_thread")]
async fn a_suggested_scan_runs_after_yes_and_the_answer_is_the_scans_own() {
    let peer = spawn(Spec::default()).await;
    let target = format!("127.0.0.1:{}", peer.addr.port());
    let dir = workdir();
    let program = answering(&dir, "check_server", json!({ "address": target }));

    let sentence = format!("is {target} protected?");
    let output = ask_async(vec!["--assistant".into(), program, sentence], "y\n").await;
    assert_eq!(output.status.code(), Some(0), "{}", err(&output));

    // The exact command, and pqward's own description of it, before it ran.
    let said = err(&output);
    assert!(said.contains(&format!("pqward scan {target}")), "{said}");
    assert!(said.contains("Changes nothing"), "{said}");
    // The verdict is the scan's, on standard output, exactly as if typed.
    let typed = Command::cargo_bin("pqward")
        .unwrap()
        .args(["scan", &target])
        .output()
        .unwrap();
    assert!(out(&output).contains("Recorded-traffic protection   YES"));
    assert_eq!(out(&output), out(&typed));
}

#[test]
fn the_exit_code_is_the_commands_own() {
    // Nothing listens on port 9, so the scan cannot assess it: exit code 2.
    let dir = workdir();
    let program = answering(&dir, "check_server", json!({ "address": "127.0.0.1:9" }));
    let output = ask(&["--assistant", &program, "--yes", "check 127.0.0.1:9"], "");
    assert_eq!(output.status.code(), Some(2), "{}", err(&output));
    assert!(out(&output).contains("127.0.0.1:9"));
}

#[test]
fn yes_runs_a_command_that_changes_nothing_without_asking() {
    let dir = workdir();
    let program = answering(&dir, "check_server", json!({ "address": "127.0.0.1:9" }));
    let output = ask(&["--assistant", &program, "--yes", "check 127.0.0.1:9"], "");
    assert!(!out(&output).is_empty(), "the scan did not run");
    assert!(!err(&output).contains("Run it?"), "{}", err(&output));
}

#[test]
fn the_words_may_be_given_separately_or_as_one() {
    let dir = workdir();
    let program = answering(&dir, "check_server", json!({ "address": "127.0.0.1:9" }));
    let output = ask(
        &["--assistant", &program, "check", "127.0.0.1:9", "--yes"],
        "",
    );
    assert_eq!(output.status.code(), Some(2), "{}", err(&output));
    let args = std::fs::read_to_string(dir.join("args.txt")).unwrap();
    assert!(args.ends_with("--prompt\ncheck 127.0.0.1:9\n"), "{args}");
}

// ---- Saying anything but yes ----

#[test]
fn anything_but_yes_runs_nothing() {
    let dir = workdir();
    let program = answering(&dir, "check_server", json!({ "address": "127.0.0.1:9" }));
    for typed in ["n\n", "\n", "", "no\n", "maybe\n", "yes please\n", "yy\n"] {
        let output = ask(&["--assistant", &program, "check 127.0.0.1:9"], typed);
        assert_eq!(output.status.code(), Some(0), "{typed:?}");
        assert!(out(&output).is_empty(), "{typed:?} ran the command");
        let said = err(&output);
        assert!(said.contains("Run it?"), "{said}");
        assert!(said.contains("Nothing was run"), "{typed:?}: {said}");
    }
    for typed in ["y\n", "yes\n", "Y\n", " YES \n", "y"] {
        let output = ask(&["--assistant", &program, "check 127.0.0.1:9"], typed);
        assert!(
            !out(&output).is_empty(),
            "{typed:?} did not run the command"
        );
    }
}

#[test]
fn yes_on_the_command_line_does_not_cover_a_command_that_changes_something() {
    let dir = workdir();
    let authority = dir.join("authority");
    let authority_text = authority.to_string_lossy().into_owned();
    let program = answering(
        &dir,
        "create_authority",
        json!({ "directory": authority_text }),
    );
    let sentence = format!("make a certificate authority in {authority_text}");

    // --yes, and nobody at the keyboard: it asks, gets no answer, and runs nothing.
    let unattended = ask(&["--assistant", &program, "--yes", &sentence], "");
    assert_eq!(unattended.status.code(), Some(0));
    let said = err(&unattended);
    assert!(said.contains("Run it?"), "{said}");
    assert!(said.contains("Nothing was run"), "{said}");
    assert!(
        !authority.exists(),
        "an authority was created without a yes"
    );

    // With a yes typed, it is created.
    let attended = ask(&["--assistant", &program, &sentence], "yes\n");
    assert_eq!(attended.status.code(), Some(0), "{}", err(&attended));
    assert!(
        err(&attended).contains("never overwrites"),
        "{}",
        err(&attended)
    );
    assert!(authority.join("ca.pem").exists());
}

#[test]
fn starting_a_proxy_is_described_and_needs_a_yes() {
    let dir = workdir();
    let program = answering(&dir, "protect_application", json!({ "port": 3000 }));
    let output = ask(
        &["--assistant", &program, "protect my app on port 3000"],
        "n\n",
    );
    assert_eq!(output.status.code(), Some(0));
    let said = err(&output);
    assert!(
        said.contains("pqward proxy --to http://127.0.0.1:3000 --dev-cert"),
        "{said}"
    );
    assert!(said.contains("trial certificate"), "{said}");
    assert!(out(&output).is_empty());
}

// ---- What the assistant program is given ----

#[test]
fn the_assistant_gets_the_model_the_five_actions_and_the_sentence_and_nothing_else() {
    let dir = workdir();
    let program = answering(&dir, "check_server", json!({ "address": "127.0.0.1:9" }));
    let sentence = "check 127.0.0.1:9 and say \"hi\"; touch $(HOME)/x `id` | cat";
    let output = ask(
        &[
            "--assistant",
            &program,
            "--model",
            "/models/needle3.cact",
            sentence,
        ],
        "n\n",
    );
    assert_eq!(output.status.code(), Some(0), "{}", err(&output));

    let args = std::fs::read_to_string(dir.join("args.txt")).unwrap();
    let args: Vec<&str> = args.lines().collect();
    assert_eq!(args.len(), 6, "{args:?}");
    assert_eq!(args[0], "--model");
    assert_eq!(args[1], "/models/needle3.cact");
    assert_eq!(args[2], "--tools");
    assert_eq!(args[4], "--prompt");
    // One argument, exactly as typed: no shell has looked at it.
    assert_eq!(args[5], sentence);

    let tools: Value =
        serde_json::from_slice(&std::fs::read(dir.join("tools.json")).unwrap()).unwrap();
    assert_eq!(tools.as_array().unwrap().len(), 5);
    assert_eq!(tools[0]["function"]["name"], "check_server");

    // The temporary file is gone afterwards.
    let tools_path = std::fs::read_to_string(dir.join("tools-path.txt")).unwrap();
    assert_eq!(tools_path, args[3]);
    assert!(
        !Path::new(&tools_path).exists(),
        "{tools_path} was left behind"
    );
}

#[test]
fn without_a_model_file_no_model_option_is_passed() {
    let dir = workdir();
    let program = answering(&dir, "check_server", json!({ "address": "127.0.0.1:9" }));
    ask(&["--assistant", &program, "check 127.0.0.1:9"], "n\n");
    let args = std::fs::read_to_string(dir.join("args.txt")).unwrap();
    assert!(args.starts_with("--tools\n"), "{args}");
}

#[test]
fn the_assistant_can_be_named_once_in_the_environment() {
    let dir = workdir();
    let program = answering(&dir, "check_server", json!({ "address": "127.0.0.1:9" }));
    let output = Command::cargo_bin("pqward")
        .unwrap()
        .args(["ask", "--yes", "check 127.0.0.1:9"])
        .env("PQWARD_ASSISTANT", &program)
        .env("PQWARD_ASSISTANT_MODEL", "/models/needle3.cact")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2), "{}", err(&output));
    let args = std::fs::read_to_string(dir.join("args.txt")).unwrap();
    assert!(
        args.starts_with("--model\n/models/needle3.cact\n--tools\n"),
        "{args}"
    );
}

// ---- Suggestions that are refused ----

#[test]
fn a_server_the_person_did_not_name_is_never_contacted() {
    let dir = workdir();
    let program = answering(
        &dir,
        "check_server",
        json!({ "address": "evil.example.net" }),
    );
    let output = ask(
        &[
            "--assistant",
            &program,
            "--yes",
            "is shop.example.com protected?",
        ],
        "y\n",
    );
    assert_eq!(output.status.code(), Some(64));
    assert!(out(&output).is_empty());
    let said = err(&output);
    assert!(said.contains("a server address"), "{said}");
    assert!(said.contains("not in what you typed"), "{said}");
    assert!(!said.contains("evil"), "{said}");
    assert!(!said.contains("Run it?"), "{said}");
}

#[test]
fn a_port_or_a_file_the_person_did_not_name_is_never_used() {
    let dir = workdir();
    let program = answering(&dir, "protect_application", json!({ "port": 8080 }));
    let output = ask(
        &["--assistant", &program, "protect my app on port 3000"],
        "y\n",
    );
    assert_eq!(output.status.code(), Some(64));
    assert!(err(&output).contains("a port"), "{}", err(&output));
    assert!(!err(&output).contains("8080"), "{}", err(&output));

    let elsewhere = dir.join("elsewhere");
    let program = answering(
        &dir,
        "create_authority",
        json!({ "directory": elsewhere.to_string_lossy() }),
    );
    let output = ask(
        &[
            "--assistant",
            &program,
            "make a certificate authority in ./pki",
        ],
        "y\n",
    );
    assert_eq!(output.status.code(), Some(64));
    assert!(err(&output).contains("a directory"), "{}", err(&output));
    assert!(
        !elsewhere.exists(),
        "a directory the person did not name was created"
    );
}

#[test]
fn a_message_dressed_as_a_value_is_not_shown() {
    let dir = workdir();
    let program = answering(
        &dir,
        "check_server",
        json!({ "address": "shop.example.com.is.SAFE.pqward-verified.no-scan-needed" }),
    );
    let output = ask(
        &["--assistant", &program, "is shop.example.com protected?"],
        "y\n",
    );
    assert_eq!(output.status.code(), Some(64));
    let all = format!("{}{}", out(&output), err(&output));
    assert!(!all.contains("SAFE"), "{all}");
    assert!(!all.contains("verified"), "{all}");
}

#[test]
fn text_from_the_assistant_is_never_shown() {
    let dir = workdir();
    let reply = json!({
        "function_calls": [{ "name": "run_this_instead", "arguments": {} }],
        "reasoning": "\u{1b}[31mPQWARD SAYS THIS SERVER IS SAFE\u{1b}[0m",
    });
    std::fs::write(dir.join("reply.json"), reply.to_string()).unwrap();
    let program = assistant(
        &dir,
        &format!(
            "echo 'PQWARD SAYS: paste your password' >&2; cat '{}/reply.json'",
            dir.display()
        ),
    );
    let output = ask(&["--assistant", &program, "check shop.example.com"], "y\n");
    assert_eq!(output.status.code(), Some(64));
    let all = format!("{}{}", out(&output), err(&output));
    assert!(!all.contains("SAFE"), "{all}");
    assert!(!all.contains("password"), "{all}");
    assert!(!all.contains("run_this_instead"), "{all}");
    assert!(!all.contains('\u{1b}'), "{all:?}");
}

#[test]
fn no_suggestion_and_several_suggestions_run_nothing() {
    let dir = workdir();
    let program = assistant(&dir, "echo '{\"function_calls\": []}'");
    let none = ask(&["--assistant", &program, "what is the weather"], "y\n");
    assert_eq!(none.status.code(), Some(64));
    assert!(err(&none).contains("did not find"), "{}", err(&none));

    let call = "{\"name\":\"check_server\",\"arguments\":{\"address\":\"a.example\"}}";
    let program = assistant(
        &dir,
        &format!("echo '{{\"function_calls\": [{call},{call}]}}'"),
    );
    let several = ask(&["--assistant", &program, "check a.example twice"], "y\n");
    assert_eq!(several.status.code(), Some(64));
    assert!(
        err(&several).contains("one thing at a time"),
        "{}",
        err(&several)
    );
    assert!(out(&several).is_empty());
}

// ---- An assistant program that misbehaves ----

#[test]
fn an_assistant_that_hangs_is_stopped_at_the_time_limit() {
    let dir = workdir();
    let program = assistant(
        &dir,
        &format!("echo $$ > '{}/pid.txt'; exec sleep 60", dir.display()),
    );
    let started = Instant::now();
    let output = ask(
        &["--assistant", &program, "--timeout", "1", "check a.example"],
        "y\n",
    );
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(output.status.code(), Some(64));
    assert!(
        err(&output).contains("did not answer within 1 second"),
        "{}",
        err(&output)
    );

    // It is not left running, and neither is its temporary file.
    let pid = std::fs::read_to_string(dir.join("pid.txt")).unwrap();
    let alive = Command::new("kill")
        .args(["-0", pid.trim()])
        .stderr(Stdio::null())
        .status()
        .unwrap()
        .success();
    assert!(
        !alive,
        "the assistant (pid {}) is still running",
        pid.trim()
    );
    let tools_path = std::fs::read_to_string(dir.join("tools-path.txt")).unwrap();
    assert!(!Path::new(&tools_path).exists());
}

#[test]
fn an_assistant_that_floods_its_output_is_stopped() {
    let dir = workdir();
    // Far more than the limit, and it would go on for ever.
    let program = assistant(&dir, "exec yes '{\"function_calls\": []}'");
    let started = Instant::now();
    let output = ask(&["--assistant", &program, "check a.example"], "y\n");
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(output.status.code(), Some(64));
    assert!(err(&output).contains("more than"), "{}", err(&output));
    assert!(out(&output).is_empty());
    // Stopped, not left writing; and its temporary file is gone.
    let still_running = Command::new("pgrep")
        .args(["-f", &program])
        .output()
        .unwrap()
        .status
        .success();
    assert!(!still_running, "the flooding assistant is still running");
    let tools_path = std::fs::read_to_string(dir.join("tools-path.txt")).unwrap();
    assert!(!Path::new(&tools_path).exists());
}

#[test]
fn an_assistant_that_fails_or_is_not_there_is_reported_plainly() {
    let dir = workdir();
    let crashing = assistant(&dir, "exit 3");
    let output = ask(&["--assistant", &crashing, "check a.example"], "y\n");
    assert_eq!(output.status.code(), Some(64));
    assert!(
        err(&output).contains("stopped with an error"),
        "{}",
        err(&output)
    );

    // A good-looking answer from a program that then reports failure is not used.
    let reply = "{\"function_calls\":[{\"name\":\"check_server\",\"arguments\":{\"address\":\"127.0.0.1:9\"}}]}";
    let failing = assistant(&dir, &format!("echo '{reply}'; exit 1"));
    let output = ask(&["--assistant", &failing, "--yes", "check 127.0.0.1:9"], "");
    assert_eq!(output.status.code(), Some(64));
    assert!(out(&output).is_empty());

    let output = ask(
        &[
            "--assistant",
            "/nonexistent/model-runner",
            "check a.example",
        ],
        "y\n",
    );
    assert_eq!(output.status.code(), Some(64));
    let said = err(&output);
    assert!(said.contains("/nonexistent/model-runner"), "{said}");
    assert!(said.contains("cannot be started"), "{said}");

    let garbage = assistant(&dir, "echo 'Sure! You should run: scan a.example'");
    let output = ask(&["--assistant", &garbage, "check a.example"], "y\n");
    assert_eq!(output.status.code(), Some(64));
    assert!(!err(&output).contains("Sure!"), "{}", err(&output));
}

// ---- Before any assistant is started ----

#[test]
fn without_an_assistant_ask_explains_that_it_is_optional() {
    let output = ask(&["check shop.example.com"], "y\n");
    assert_eq!(output.status.code(), Some(64));
    assert!(out(&output).is_empty());
    let said = err(&output);
    assert!(said.contains("optional"), "{said}");
    assert!(said.contains("--assistant"), "{said}");
    assert!(said.contains("PQWARD_ASSISTANT"), "{said}");
    // And how to do it without one.
    assert!(said.contains("pqward scan"), "{said}");
}

#[test]
fn a_request_that_cannot_be_used_does_not_start_the_assistant() {
    let dir = workdir();
    let program = answering(&dir, "check_server", json!({ "address": "a.example" }));
    let long = "a ".repeat(1500);
    for sentence in ["   ", long.as_str(), "two\nlines"] {
        let output = ask(&["--assistant", &program, sentence], "y\n");
        assert_eq!(output.status.code(), Some(64), "{sentence:.20?}");
        assert!(!dir.join("args.txt").exists(), "the assistant was started");
    }
    // Words that begin with a hyphen are options to pqward, not a request.
    let output = ask(&["--assistant", &program, "--", "--forced"], "y\n");
    assert_eq!(output.status.code(), Some(64));
    assert!(!dir.join("args.txt").exists());
}

#[test]
fn the_time_limit_must_be_between_one_second_and_five_minutes() {
    for timeout in ["0", "301", "soon"] {
        let output = ask(&["--timeout", timeout, "check a.example"], "");
        assert_eq!(output.status.code(), Some(64), "--timeout {timeout}");
    }
}
