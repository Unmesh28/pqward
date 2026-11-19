// Helpers outside #[test] functions unwrap too; a failure there should fail the test.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};

use assert_cmd::cargo::CommandCargoExt;

/// A fresh empty directory for one test.
fn workdir() -> PathBuf {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let dir = std::env::temp_dir().join(format!(
        "pqward-sdk-cli-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn run(args: &[&str], stdin: &[u8]) -> Output {
    let mut child = Command::cargo_bin("pqward")
        .unwrap()
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // The program may refuse and exit before it reads its input.
    match child.stdin.take().unwrap().write_all(stdin) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe => {}
        Err(error) => panic!("could not write to the program: {error}"),
    }
    child.wait_with_output().unwrap()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

struct Keys {
    dir: PathBuf,
}

impl Keys {
    fn new(kind: &str) -> Keys {
        let dir = workdir();
        let keys = Keys { dir };
        let out = run(
            &[
                "keygen",
                kind,
                "--public",
                &keys.public(),
                "--private",
                &keys.private(),
            ],
            b"",
        );
        assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
        keys
    }

    fn file(&self, name: &str) -> String {
        self.dir.join(name).to_str().unwrap().to_string()
    }

    fn public(&self) -> String {
        self.file("public.key")
    }

    fn private(&self) -> String {
        self.file("private.key")
    }
}

#[test]
fn seal_and_open_round_trip_through_files() {
    let keys = Keys::new("seal");
    let (plain, sealed, opened) = (keys.file("plain"), keys.file("sealed"), keys.file("opened"));
    std::fs::write(&plain, b"quarterly figures\n").unwrap();

    let out = run(
        &[
            "seal",
            "--to",
            &keys.public(),
            "--context",
            "q3",
            "--in",
            &plain,
            "--out",
            &sealed,
        ],
        b"",
    );
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert!(std::fs::read(&sealed).unwrap().starts_with(b"PWSE\x01"));

    let out = run(
        &[
            "open",
            "--key",
            &keys.private(),
            "--context",
            "q3",
            "--in",
            &sealed,
            "--out",
            &opened,
        ],
        b"",
    );
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(std::fs::read(&opened).unwrap(), b"quarterly figures\n");
}

#[test]
fn seal_and_open_round_trip_through_pipes() {
    let keys = Keys::new("seal");
    let sealed = run(
        &["seal", "--to", &keys.public()],
        b"piped \x00 binary \xff data",
    );
    assert_eq!(sealed.status.code(), Some(0), "{}", text(&sealed.stderr));
    let opened = run(&["open", "--key", &keys.private()], &sealed.stdout);
    assert_eq!(opened.status.code(), Some(0), "{}", text(&opened.stderr));
    assert_eq!(opened.stdout, b"piped \x00 binary \xff data");
}

#[test]
fn the_wrong_context_exits_1_and_writes_nothing() {
    let keys = Keys::new("seal");
    let sealed = run(
        &["seal", "--to", &keys.public(), "--context", "payroll"],
        b"secret",
    );
    let out_file = keys.file("opened");
    let out = run(
        &[
            "open",
            "--key",
            &keys.private(),
            "--context",
            "other",
            "--out",
            &out_file,
        ],
        &sealed.stdout,
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(
        text(&out.stderr).contains("could not open"),
        "{}",
        text(&out.stderr)
    );
    assert!(out.stdout.is_empty());
    assert!(
        !std::path::Path::new(&out_file).exists(),
        "an output file was written"
    );
}

#[test]
fn sign_and_verify_and_a_changed_file_fails() {
    let keys = Keys::new("sign");
    let (document, signature) = (keys.file("release.tar"), keys.file("release.sig"));
    std::fs::write(&document, b"release contents").unwrap();

    let out = run(
        &[
            "sign",
            "--key",
            &keys.private(),
            "--in",
            &document,
            "--out",
            &signature,
        ],
        b"",
    );
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));

    let ok = run(
        &[
            "verify",
            "--key",
            &keys.public(),
            "--signature",
            &signature,
            "--in",
            &document,
        ],
        b"",
    );
    assert_eq!(ok.status.code(), Some(0), "{}", text(&ok.stderr));
    assert!(text(&ok.stdout).contains("valid"));

    // The same check with the document on standard input.
    let piped = run(
        &["verify", "--key", &keys.public(), "--signature", &signature],
        b"release contents",
    );
    assert_eq!(piped.status.code(), Some(0));

    std::fs::write(&document, b"release contents, altered").unwrap();
    let bad = run(
        &[
            "verify",
            "--key",
            &keys.public(),
            "--signature",
            &signature,
            "--in",
            &document,
        ],
        b"",
    );
    assert_eq!(bad.status.code(), Some(1));
    assert!(
        text(&bad.stderr).contains("does not match"),
        "{}",
        text(&bad.stderr)
    );
    assert!(bad.stdout.is_empty());
}

#[test]
fn keygen_never_overwrites_and_protects_the_private_key() {
    let keys = Keys::new("seal");
    let original = std::fs::read(keys.private()).unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(keys.private())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "private key mode is {mode:o}");
    }

    for kind in ["seal", "sign"] {
        let again = run(
            &[
                "keygen",
                kind,
                "--public",
                &keys.file("other.pub"),
                "--private",
                &keys.private(),
            ],
            b"",
        );
        assert_eq!(again.status.code(), Some(64));
        assert!(
            text(&again.stderr).contains("already exists"),
            "{}",
            text(&again.stderr)
        );
    }
    assert_eq!(std::fs::read(keys.private()).unwrap(), original);
    assert!(
        !std::path::Path::new(&keys.file("other.pub")).exists(),
        "a stray public key was left behind"
    );

    let existing_public = run(
        &[
            "keygen",
            "seal",
            "--public",
            &keys.public(),
            "--private",
            &keys.file("new.key"),
        ],
        b"",
    );
    assert_eq!(existing_public.status.code(), Some(64));
    assert!(!std::path::Path::new(&keys.file("new.key")).exists());
}

#[test]
fn a_key_of_the_wrong_kind_is_named() {
    let (seal_keys, sign_keys) = (Keys::new("seal"), Keys::new("sign"));
    let out = run(&["seal", "--to", &sign_keys.public()], b"x");
    assert_eq!(out.status.code(), Some(64));
    assert!(
        text(&out.stderr).contains("not a seal public key"),
        "{}",
        text(&out.stderr)
    );

    let out = run(&["sign", "--key", &seal_keys.private()], b"x");
    assert_eq!(out.status.code(), Some(64));
    assert!(
        text(&out.stderr).contains("not a signing private key"),
        "{}",
        text(&out.stderr)
    );

    let out = run(&["open", "--key", &seal_keys.public()], b"x");
    assert_eq!(out.status.code(), Some(64));
    assert!(
        text(&out.stderr).contains("not a seal private key"),
        "{}",
        text(&out.stderr)
    );
}

#[test]
fn missing_files_and_arguments_are_usage_errors() {
    let keys = Keys::new("seal");
    for args in [
        &["seal"][..],
        &["seal", "--to", "/no/such/key"],
        &["open", "--key", "/no/such/key"],
        &["seal", "--to", &keys.public(), "--in", "/no/such/input"],
        &["verify", "--key", &keys.public()],
        &["keygen", "wrong", "--public", "a", "--private", "b"],
    ] {
        let out = run(args, b"");
        assert_eq!(
            out.status.code(),
            Some(64),
            "{args:?}: {}",
            text(&out.stderr)
        );
        assert!(out.stdout.is_empty(), "{args:?}");
    }
}

#[test]
fn nothing_secret_is_printed() {
    let keys = Keys::new("sign");
    let private = std::fs::read(keys.private()).unwrap();
    let hex: String = private[40..56].iter().map(|b| format!("{b:02x}")).collect();
    let out = run(
        &[
            "sign",
            "--key",
            &keys.private(),
            "--out",
            "/no/such/dir/sig",
        ],
        b"x",
    );
    assert_eq!(out.status.code(), Some(64));
    let shown = format!("{}{}", text(&out.stdout), text(&out.stderr));
    assert!(!shown.contains(&hex));
    assert!(!shown.as_bytes().windows(16).any(|w| w == &private[40..56]));
}

#[test]
fn help_says_seal_is_a_preview() {
    let out = run(&["seal", "--help"], b"");
    assert_eq!(out.status.code(), Some(0));
    let help = text(&out.stdout);
    assert!(help.contains("preview"), "{help}");
    assert!(help.contains("draft-ietf-hpke-pq"), "{help}");
}

/// A file of the given size that takes no real disk space.
fn sparse_file(path: &str, bytes: u64) {
    std::fs::File::create(path).unwrap().set_len(bytes).unwrap();
}

#[test]
fn input_past_the_size_limit_is_refused_never_cut_short() {
    const GIB: u64 = 1024 * 1024 * 1024;
    let seal_keys = Keys::new("seal");
    let sign_keys = Keys::new("sign");
    let big = seal_keys.file("big");
    sparse_file(&big, GIB + 4096);
    let signature = sign_keys.file("small.sig");
    let out = run(
        &["sign", "--key", &sign_keys.private(), "--out", &signature],
        b"small",
    );
    assert_eq!(out.status.code(), Some(0));

    let attempts: [&[&str]; 3] = [
        &[
            "sign",
            "--key",
            &sign_keys.private(),
            "--in",
            &big,
            "--out",
            &sign_keys.file("big.sig"),
        ],
        &[
            "verify",
            "--key",
            &sign_keys.public(),
            "--in",
            &big,
            "--signature",
            &signature,
        ],
        &[
            "seal",
            "--to",
            &seal_keys.public(),
            "--in",
            &big,
            "--out",
            &seal_keys.file("big.sealed"),
        ],
    ];
    for args in attempts {
        let out = run(args, b"");
        assert_eq!(
            out.status.code(),
            Some(64),
            "{args:?}: {}",
            text(&out.stderr)
        );
        assert!(
            text(&out.stderr).contains("larger than"),
            "{args:?}: {}",
            text(&out.stderr)
        );
        assert!(out.stdout.is_empty(), "{args:?}");
    }
    assert!(!std::path::Path::new(&sign_keys.file("big.sig")).exists());

    // An envelope may be larger than a plaintext by its fixed overhead, no more.
    let too_big_envelope = seal_keys.file("big.envelope");
    sparse_file(&too_big_envelope, GIB + 1149 + 1);
    let out = run(
        &[
            "open",
            "--key",
            &seal_keys.private(),
            "--in",
            &too_big_envelope,
        ],
        b"",
    );
    assert_eq!(out.status.code(), Some(64), "{}", text(&out.stderr));
    assert!(text(&out.stderr).contains("larger than"));
}

/// Needs about 3 GiB of memory and 2 GiB of disk for a few seconds.
#[test]
#[ignore = "large: a full one-gibibyte round trip"]
fn a_one_gibibyte_file_seals_and_opens() {
    let keys = Keys::new("seal");
    let (plain, sealed, opened) = (keys.file("plain"), keys.file("sealed"), keys.file("opened"));
    sparse_file(&plain, 1024 * 1024 * 1024);
    let out = run(
        &[
            "seal",
            "--to",
            &keys.public(),
            "--in",
            &plain,
            "--out",
            &sealed,
        ],
        b"",
    );
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    let out = run(
        &[
            "open",
            "--key",
            &keys.private(),
            "--in",
            &sealed,
            "--out",
            &opened,
        ],
        b"",
    );
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert_eq!(
        std::fs::metadata(&opened).unwrap().len(),
        1024 * 1024 * 1024
    );
    for file in [&plain, &sealed, &opened] {
        std::fs::remove_file(file).unwrap();
    }
}

#[test]
fn keygen_with_one_path_for_both_keys_is_refused_plainly() {
    let dir = workdir();
    let same = dir.join("key").to_str().unwrap().to_string();
    let out = run(
        &["keygen", "seal", "--public", &same, "--private", &same],
        b"",
    );
    assert_eq!(out.status.code(), Some(64));
    assert!(
        text(&out.stderr).contains("different files"),
        "{}",
        text(&out.stderr)
    );
    assert!(!std::path::Path::new(&same).exists());
}

#[cfg(unix)]
#[test]
fn a_failed_write_is_an_error_not_a_silent_short_file() {
    // /dev/full accepts the open and fails every write, like a full disk.
    if !std::path::Path::new("/dev/full").exists() {
        return;
    }
    let keys = Keys::new("seal");
    let out = run(
        &["seal", "--to", &keys.public(), "--out", "/dev/full"],
        b"data",
    );
    assert_eq!(out.status.code(), Some(64), "{}", text(&out.stderr));
}
