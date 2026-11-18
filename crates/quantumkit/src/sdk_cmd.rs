//! `keygen`, `seal`, `open`, `sign` and `verify`: the SDK from the command line.
//!
//! Exit codes: 0 on success; 1 when `open` or `verify` fails, which is an answer
//! and not an error; 64 when the command or a file cannot be used.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, ValueEnum};
use qk_seal::{Error, KeyPair};

use crate::EXIT_USAGE;

/// One more byte than `seal` accepts, so an oversized input is noticed, not truncated.
const READ_LIMIT: u64 = 1024 * 1024 * 1024 + 1;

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
struct Unusable(String);

fn unusable(message: impl Into<String>) -> Unusable {
    Unusable(message.into())
}

fn finish(outcome: Result<ExitCode, Unusable>) -> ExitCode {
    outcome.unwrap_or_else(|Unusable(message)| {
        eprintln!("quantumkit: {message}");
        ExitCode::from(EXIT_USAGE)
    })
}

fn read_file(path: &Path, what: &str) -> Result<Vec<u8>, Unusable> {
    std::fs::read(path)
        .map_err(|error| unusable(format!("cannot read {what} {}: {error}", path.display())))
}

fn read_input(path: Option<&Path>) -> Result<Vec<u8>, Unusable> {
    let mut data = Vec::new();
    let read = match path {
        Some(path) => std::fs::File::open(path)
            .and_then(|file| file.take(READ_LIMIT).read_to_end(&mut data))
            .map_err(|error| format!("cannot read {}: {error}", path.display())),
        None => std::io::stdin()
            .lock()
            .take(READ_LIMIT)
            .read_to_end(&mut data)
            .map_err(|error| format!("cannot read standard input: {error}")),
    };
    read.map(|_| data).map_err(unusable)
}

fn write_output(path: Option<&Path>, data: &[u8]) -> Result<(), Unusable> {
    match path {
        Some(path) => std::fs::write(path, data)
            .map_err(|error| unusable(format!("cannot write {}: {error}", path.display()))),
        // A closed pipe is the reader's choice, not a failure.
        None => {
            let _ = std::io::stdout().lock().write_all(data);
            Ok(())
        }
    }
}

/// An SDK error that means the inputs cannot be used, as opposed to an answer.
fn sdk(error: Error) -> Unusable {
    unusable(error.to_string())
}

/// Create a file that must not already exist. The private key is readable by its
/// owner only.
fn create_new(path: &Path, data: &[u8], private: bool) -> Result<(), Unusable> {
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
                "{} already exists; keygen never overwrites a key",
                path.display()
            ))
        } else {
            unusable(format!("cannot create {}: {error}", path.display()))
        }
    })?;
    file.write_all(data)
        .map_err(|error| unusable(format!("cannot write {}: {error}", path.display())))
}

pub fn keygen(args: KeygenArgs) -> ExitCode {
    finish((|| {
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
            KeyKind::Seal => qk_seal::generate_seal_key(),
            KeyKind::Sign => qk_seal::generate_sign_key(),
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
        let plaintext = read_input(args.io.input.as_deref())?;
        let envelope = qk_seal::seal(&key, &plaintext, args.context.as_bytes()).map_err(sdk)?;
        write_output(args.io.output.as_deref(), &envelope)?;
        Ok(ExitCode::SUCCESS)
    })())
}

pub fn open(args: OpenArgs) -> ExitCode {
    finish((|| {
        let key = read_file(&args.key, "the private key")?;
        let envelope = read_input(args.io.input.as_deref())?;
        match qk_seal::open(&key, &envelope, args.context.as_bytes()) {
            Ok(plaintext) => {
                write_output(args.io.output.as_deref(), &plaintext)?;
                Ok(ExitCode::SUCCESS)
            }
            // The answer is "no". Nothing is written anywhere.
            Err(Error::OpenFailed) => {
                eprintln!("quantumkit: {}", Error::OpenFailed);
                Ok(ExitCode::FAILURE)
            }
            Err(other) => Err(sdk(other)),
        }
    })())
}

pub fn sign(args: SignArgs) -> ExitCode {
    finish((|| {
        let key = read_file(&args.key, "the private key")?;
        let message = read_input(args.io.input.as_deref())?;
        let signature = qk_seal::sign(&key, &message).map_err(sdk)?;
        write_output(args.io.output.as_deref(), &signature)?;
        Ok(ExitCode::SUCCESS)
    })())
}

pub fn verify(args: VerifyArgs) -> ExitCode {
    finish((|| {
        let key = read_file(&args.key, "the public key")?;
        let signature = read_file(&args.signature, "the signature")?;
        let message = read_input(args.input.as_deref())?;
        match qk_seal::verify(&key, &message, &signature) {
            Ok(()) => {
                println!("signature is valid");
                Ok(ExitCode::SUCCESS)
            }
            Err(Error::VerifyFailed) => {
                eprintln!("quantumkit: {}", Error::VerifyFailed);
                Ok(ExitCode::FAILURE)
            }
            Err(other) => Err(sdk(other)),
        }
    })())
}
