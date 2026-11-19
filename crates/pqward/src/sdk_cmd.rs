//! `keygen`, `seal`, `open`, `sign` and `verify`: the SDK from the command line.
//!
//! Exit codes: 0 on success; 1 when `open` or `verify` fails, which is an answer
//! and not an error; 64 when the command or a file cannot be used.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, ValueEnum};
use pqward_seal::{Error, KeyPair, ENVELOPE_OVERHEAD, MAX_PLAINTEXT};
use zeroize::Zeroizing;

use crate::EXIT_USAGE;

/// The most data one command takes: a message to seal, sign or verify.
const MESSAGE_LIMIT: u64 = MAX_PLAINTEXT as u64;
/// An envelope holds a message of that size, plus its fixed overhead.
const ENVELOPE_LIMIT: u64 = MESSAGE_LIMIT + ENVELOPE_OVERHEAD as u64;

#[derive(Clone, Copy, ValueEnum)]
pub enum KeyKind {
    /// For `seal` and `open`.
    Seal,
    /// For `sign` and `verify`.
    Sign,
}

#[derive(Args)]
pub struct KeygenArgs {
    /// Which pair of commands the key is for.
    kind: KeyKind,
    /// Where to write the public key. Share this file.
    #[arg(long, value_name = "PATH")]
    public: PathBuf,
    /// Where to write the private key. Keep this file secret.
    #[arg(long, value_name = "PATH")]
    private: PathBuf,
}

#[derive(Args)]
pub struct InOut {
    /// Read from this file instead of standard input.
    #[arg(long = "in", value_name = "PATH")]
    input: Option<PathBuf>,
    /// Write to this file instead of standard output.
    #[arg(long = "out", value_name = "PATH")]
    output: Option<PathBuf>,
}

#[derive(Args)]
pub struct SealArgs {
    /// The recipient's seal public key.
    #[arg(long = "to", value_name = "PUBLIC KEY")]
    to: PathBuf,
    /// Text that ties the result to a purpose. `open` needs the same text.
    #[arg(long, value_name = "TEXT", default_value = "")]
    context: String,
    #[command(flatten)]
    io: InOut,
}

#[derive(Args)]
pub struct OpenArgs {
    /// Your seal private key.
    #[arg(long, value_name = "PRIVATE KEY")]
    key: PathBuf,
    /// The context text given to `seal`.
    #[arg(long, value_name = "TEXT", default_value = "")]
    context: String,
    #[command(flatten)]
    io: InOut,
}

#[derive(Args)]
pub struct SignArgs {
    /// Your signing private key.
    #[arg(long, value_name = "PRIVATE KEY")]
    key: PathBuf,
    #[command(flatten)]
    io: InOut,
}

#[derive(Args)]
pub struct VerifyArgs {
    /// The signer's public key.
    #[arg(long, value_name = "PUBLIC KEY")]
    key: PathBuf,
    /// The signature file made by `sign`.
    #[arg(long, value_name = "PATH")]
    signature: PathBuf,
    /// The signed file. Standard input if not given.
    #[arg(long = "in", value_name = "PATH")]
    input: Option<PathBuf>,
}

/// A failure that is the user's to fix: a message for stderr, exit 64.
pub(crate) struct Unusable(pub(crate) String);

pub(crate) fn unusable(message: impl Into<String>) -> Unusable {
    Unusable(message.into())
}

pub(crate) fn finish(outcome: Result<ExitCode, Unusable>) -> ExitCode {
    outcome.unwrap_or_else(|Unusable(message)| {
        eprintln!("pqward: {message}");
        ExitCode::from(EXIT_USAGE)
    })
}

pub(crate) fn read_file(path: &Path, what: &str) -> Result<Vec<u8>, Unusable> {
    std::fs::read(path)
        .map_err(|error| unusable(format!("cannot read {what} {}: {error}", path.display())))
}

/// A private key file. The bytes are wiped when the value is dropped.
fn read_private_key(path: &Path) -> Result<Zeroizing<Vec<u8>>, Unusable> {
    read_file(path, "the private key").map(Zeroizing::new)
}

fn too_large(limit: u64) -> Unusable {
    unusable(format!(
        "the input is larger than the {} bytes this release handles in one piece; nothing was done",
        limit
    ))
}

/// Read everything from `source`, refusing anything over `limit` bytes.
///
/// The input is never cut short: a signature or a seal over part of a file would
/// look like one over the whole of it.
fn read_limited(mut source: impl Read, limit: u64) -> Result<Vec<u8>, ReadFailure> {
    let mut data = Vec::new();
    // One byte past the limit is enough to know the input is too long.
    source
        .by_ref()
        .take(limit.saturating_add(1))
        .read_to_end(&mut data)
        .map_err(ReadFailure::Io)?;
    if u64::try_from(data.len()).unwrap_or(u64::MAX) > limit {
        return Err(ReadFailure::TooLarge);
    }
    Ok(data)
}

enum ReadFailure {
    TooLarge,
    Io(std::io::Error),
}

fn read_input(path: Option<&Path>, limit: u64) -> Result<Vec<u8>, Unusable> {
    let (outcome, name) = match path {
        Some(path) => {
            let name = path.display().to_string();
            let file = std::fs::File::open(path)
                .map_err(|error| unusable(format!("cannot read {name}: {error}")))?;
            // A file's size is known before any of it is read into memory.
            let size = file.metadata().map(|metadata| metadata.len()).unwrap_or(0);
            if size > limit {
                return Err(too_large(limit));
            }
            (read_limited(file, limit), name)
        }
        None => (
            read_limited(std::io::stdin().lock(), limit),
            "standard input".to_string(),
        ),
    };
    outcome.map_err(|failure| match failure {
        ReadFailure::TooLarge => too_large(limit),
        ReadFailure::Io(error) => unusable(format!("cannot read {name}: {error}")),
    })
}

/// Write all of `data`, or say why not. Only a reader that went away (a closed
/// pipe, as with `| head`) is not an error; a full disk is.
fn write_all_to(mut sink: impl Write, data: &[u8]) -> std::io::Result<()> {
    match sink.write_all(data).and_then(|()| sink.flush()) {
        Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe => Ok(()),
        other => other,
    }
}

pub(crate) fn write_output(path: Option<&Path>, data: &[u8]) -> Result<(), Unusable> {
    match path {
        Some(path) => std::fs::write(path, data)
            .map_err(|error| unusable(format!("cannot write {}: {error}", path.display()))),
        None => write_all_to(std::io::stdout().lock(), data)
            .map_err(|error| unusable(format!("cannot write standard output: {error}"))),
    }
}

/// An SDK error that means the inputs cannot be used, as opposed to an answer.
fn sdk(error: Error) -> Unusable {
    unusable(error.to_string())
}

/// Create a file that must not already exist. A private file is readable by its
/// owner only.
pub(crate) fn create_new(path: &Path, data: &[u8], private: bool) -> Result<(), Unusable> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    #[cfg(not(unix))]
    let _ = private;
    let mut file = options.open(path).map_err(|error| {
        if error.kind() == std::io::ErrorKind::AlreadyExists {
            unusable(format!(
                "{} already exists; it will not be overwritten",
                path.display()
            ))
        } else {
            unusable(format!("cannot create {}: {error}", path.display()))
        }
    })?;
    file.write_all(data).map_err(|error| {
        // Do not leave an empty or partial key behind: it would block the next
        // attempt with "already exists".
        let _ = std::fs::remove_file(path);
        unusable(format!("cannot write {}: {error}", path.display()))
    })
}

pub fn keygen(args: KeygenArgs) -> ExitCode {
    finish((|| {
        if args.public == args.private {
            return Err(unusable(
                "the public and private keys must go to different files",
            ));
        }
        // Checked before any key is made, so a refusal leaves nothing behind.
        for path in [&args.public, &args.private] {
            if path.exists() {
                return Err(unusable(format!(
                    "{} already exists; keygen never overwrites a key",
                    path.display()
                )));
            }
        }
        let keys: KeyPair = match args.kind {
            KeyKind::Seal => pqward_seal::generate_seal_key(),
            KeyKind::Sign => pqward_seal::generate_sign_key(),
        }
        .map_err(sdk)?;
        create_new(&args.private, &keys.private, true)?;
        if let Err(failure) = create_new(&args.public, &keys.public, false) {
            // Do not leave half a key pair.
            let _ = std::fs::remove_file(&args.private);
            return Err(failure);
        }
        Ok(ExitCode::SUCCESS)
    })())
}

pub fn seal(args: SealArgs) -> ExitCode {
    finish((|| {
        let key = read_file(&args.to, "the public key")?;
        let plaintext = read_input(args.io.input.as_deref(), MESSAGE_LIMIT)?;
        let envelope = pqward_seal::seal(&key, &plaintext, args.context.as_bytes()).map_err(sdk)?;
        write_output(args.io.output.as_deref(), &envelope)?;
        Ok(ExitCode::SUCCESS)
    })())
}

pub fn open(args: OpenArgs) -> ExitCode {
    finish((|| {
        let key = read_private_key(&args.key)?;
        let envelope = read_input(args.io.input.as_deref(), ENVELOPE_LIMIT)?;
        match pqward_seal::open(&key, &envelope, args.context.as_bytes()) {
            Ok(plaintext) => {
                write_output(args.io.output.as_deref(), &plaintext)?;
                Ok(ExitCode::SUCCESS)
            }
            // The answer is "no". Nothing is written anywhere.
            Err(Error::OpenFailed) => {
                eprintln!("pqward: {}", Error::OpenFailed);
                Ok(ExitCode::FAILURE)
            }
            Err(other) => Err(sdk(other)),
        }
    })())
}

pub fn sign(args: SignArgs) -> ExitCode {
    finish((|| {
        let key = read_private_key(&args.key)?;
        let message = read_input(args.io.input.as_deref(), MESSAGE_LIMIT)?;
        let signature = pqward_seal::sign(&key, &message).map_err(sdk)?;
        write_output(args.io.output.as_deref(), &signature)?;
        Ok(ExitCode::SUCCESS)
    })())
}

pub fn verify(args: VerifyArgs) -> ExitCode {
    finish((|| {
        let key = read_file(&args.key, "the public key")?;
        let signature = read_file(&args.signature, "the signature")?;
        let message = read_input(args.input.as_deref(), MESSAGE_LIMIT)?;
        match pqward_seal::verify(&key, &message, &signature) {
            Ok(()) => {
                println!("signature is valid");
                Ok(ExitCode::SUCCESS)
            }
            Err(Error::VerifyFailed) => {
                eprintln!("pqward: {}", Error::VerifyFailed);
                Ok(ExitCode::FAILURE)
            }
            Err(other) => Err(sdk(other)),
        }
    })())
}

#[cfg(test)]
mod tests {
    use std::io::{self, Write};

    use super::*;

    #[test]
    fn reading_stops_at_the_limit_and_never_returns_part_of_the_input() {
        let ten = [7u8; 10];
        assert!(matches!(read_limited(&ten[..], 10), Ok(data) if data.len() == 10));
        assert!(matches!(read_limited(&ten[..], 11), Ok(data) if data.len() == 10));
        assert!(matches!(
            read_limited(&ten[..], 9),
            Err(ReadFailure::TooLarge)
        ));
        assert!(matches!(
            read_limited(&ten[..], 0),
            Err(ReadFailure::TooLarge)
        ));
        assert!(matches!(read_limited(&[][..], 0), Ok(data) if data.is_empty()));
    }

    #[test]
    fn an_envelope_may_exceed_a_message_by_exactly_its_overhead() {
        assert_eq!(MESSAGE_LIMIT, 1024 * 1024 * 1024);
        assert_eq!(ENVELOPE_LIMIT, MESSAGE_LIMIT + 1149);
    }

    /// A writer that fails every write with the given kind of error.
    struct Failing(io::ErrorKind);

    impl Write for Failing {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::Error::from(self.0))
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn only_a_closed_pipe_is_forgiven_when_writing() {
        assert!(write_all_to(Failing(io::ErrorKind::BrokenPipe), b"data").is_ok());
        for kind in [
            io::ErrorKind::StorageFull,
            io::ErrorKind::Other,
            io::ErrorKind::PermissionDenied,
        ] {
            assert!(write_all_to(Failing(kind), b"data").is_err(), "{kind:?}");
        }
        assert!(write_all_to(Vec::new(), b"data").is_ok());
    }
}
