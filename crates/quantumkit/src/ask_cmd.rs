//! `ask`: an optional helper for people who do not know the commands.
//!
//! The person types a sentence. A language-model program that they installed
//! and named is asked which of five QuantumKit actions the sentence means.
//! `qk-ask` checks the reply; this module runs the program, shows the suggested
//! command, and asks before anything is run. The command then runs through the
//! same parser and the same code as one that was typed, so every result is the
//! command's own. No model is part of QuantumKit, and nothing here is needed
//! by any other command.

use std::ffi::OsString;
use std::io::{BufRead, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitCode, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use clap::Args;
use qk_ask::{check_sentence, suggestion, tools_json, REPLY_LIMIT};

use crate::sdk_cmd::create_new;
use crate::EXIT_USAGE;

/// How often a finished assistant is looked for while waiting for it to exit.
const POLL: Duration = Duration::from_millis(20);

#[derive(Args)]
pub struct AskArgs {
    /// What you want to do, in your own words. Name the server, port or
    /// directory you mean exactly.
    #[arg(required = true, value_name = "WORDS")]
    words: Vec<String>,

    /// The assistant program to ask: a small language-model runner you have
    /// installed. Also read from QUANTUMKIT_ASSISTANT.
    #[arg(long, value_name = "PROGRAM")]
    assistant: Option<PathBuf>,

    /// The model file the assistant should load, passed to it as `--model`.
    /// Also read from QUANTUMKIT_ASSISTANT_MODEL.
    #[arg(long, value_name = "FILE")]
    model: Option<PathBuf>,

    /// Seconds the assistant may take to answer (1 to 300).
    #[arg(long, value_name = "SECS", default_value_t = 30, value_parser = clap::value_parser!(u64).range(1..=300))]
    timeout: u64,

    /// Do not ask before running a command that changes nothing (a scan or a
    /// check). A command that starts something or writes files always asks.
    #[arg(long)]
    yes: bool,
}

/// A setting from a flag or, failing that, from the environment. An empty
/// variable counts as unset.
fn setting(flag: Option<PathBuf>, variable: &str) -> Option<PathBuf> {
    flag.or_else(|| {
        std::env::var_os(variable)
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
    })
}

fn refuse(message: impl std::fmt::Display) -> ExitCode {
    eprintln!("quantumkit: {message}");
    ExitCode::from(EXIT_USAGE)
}

/// The file holding the list of actions, removed when this value is dropped.
struct ToolsFile(PathBuf);

impl ToolsFile {
    fn create() -> Result<ToolsFile, String> {
        let mut random = [0u8; 8];
        aws_lc_rs::rand::fill(&mut random)
            .map_err(|_| "the system gave no random numbers for a temporary file name")?;
        let name: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
        let path = std::env::temp_dir().join(format!("quantumkit-actions-{name}.json"));
        // Created new and readable by this user only: nothing else can have put
        // a file of its own there for the assistant to read.
        create_new(&path, tools_json().as_bytes(), true).map_err(|failure| failure.0)?;
        Ok(ToolsFile(path))
    }
}

impl Drop for ToolsFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Stops the assistant if it is still running when this value is dropped.
struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Run the assistant program and return what it wrote, within the limits.
fn consult(
    program: &Path,
    model: Option<&Path>,
    sentence: &str,
    limit: Duration,
) -> Result<Vec<u8>, String> {
    let tools = ToolsFile::create()?;
    let mut command = Command::new(program);
    if let Some(model) = model {
        command.arg("--model").arg(model);
    }
    // The program is started directly, with the sentence as one argument: no
    // shell reads it. It gets no input, and what it writes to its error stream
    // is discarded, so nothing it prints can reach the person as if QuantumKit
    // had said it.
    command
        .arg("--tools")
        .arg(&tools.0)
        .arg("--prompt")
        .arg(sentence)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let child = command.spawn().map_err(|error| {
        format!(
            "the assistant program {} cannot be started: {error}",
            program.display()
        )
    })?;
    let mut running = Running(child);
    let Some(stdout) = running.0.stdout.take() else {
        return Err("the assistant program's output cannot be read".to_string());
    };

    let deadline = Instant::now() + limit;
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        let mut reply = Vec::new();
        // One byte past the limit is enough to know it was exceeded.
        let outcome = stdout
            .take(REPLY_LIMIT as u64 + 1)
            .read_to_end(&mut reply)
            .map(|_| reply);
        let _ = sender.send(outcome);
    });
    let too_slow = || {
        format!(
            "the assistant did not answer within {} second{}. Nothing was run",
            limit.as_secs(),
            if limit.as_secs() == 1 { "" } else { "s" }
        )
    };
    let reply = match receiver.recv_timeout(limit) {
        Ok(Ok(reply)) => reply,
        Ok(Err(error)) => return Err(format!("the assistant's answer cannot be read: {error}")),
        Err(_) => return Err(too_slow()),
    };
    if reply.len() > REPLY_LIMIT {
        return Err(format!(
            "the assistant wrote more than {} KiB, which is not an answer. Nothing was run",
            REPLY_LIMIT / 1024
        ));
    }
    // Its output has ended. It should now exit, and say whether it succeeded.
    let status = loop {
        match running.0.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() >= deadline => return Err(too_slow()),
            Ok(None) => std::thread::sleep(POLL),
            Err(error) => return Err(format!("the assistant program was lost: {error}")),
        }
    };
    if !status.success() {
        return Err(
            "the assistant program stopped with an error, so its answer was not used".to_string(),
        );
    }
    Ok(reply)
}

/// Work out which command the person means and whether to run it.
///
/// Returns the command line to run, without the program name, or the exit code
/// to stop with: 0 when the person declined, 64 when no usable suggestion was
/// made.
pub fn resolve(args: AskArgs) -> Result<Vec<OsString>, ExitCode> {
    let sentence = args.words.join(" ");
    check_sentence(&sentence).map_err(refuse)?;

    let Some(program) = setting(args.assistant, "QUANTUMKIT_ASSISTANT") else {
        return Err(refuse(
            "`ask` is an optional helper, and no assistant has been set up for it.\n\
             \n\
             It hands your sentence to a small language-model program that you install\n\
             yourself, and shows you the command it suggests before anything is run.\n\
             Name that program with --assistant <PROGRAM> (and --model <FILE> if it\n\
             needs one), or set QUANTUMKIT_ASSISTANT and QUANTUMKIT_ASSISTANT_MODEL.\n\
             docs/assistant.md has the details.\n\
             \n\
             Everything works without it. The commands themselves:\n\
             \x20 quantumkit scan <server>                   is this server protected?\n\
             \x20 quantumkit proxy --to http://127.0.0.1:<port> --dev-cert\n\
             \x20                                            try protecting an application\n\
             \x20 quantumkit doctor <the same flags>         is my proxy set up correctly?\n\
             \x20 quantumkit pki init --dir <directory>      make a private certificate authority\n\
             \x20 quantumkit --help                          everything else",
        ));
    };
    let model = setting(args.model, "QUANTUMKIT_ASSISTANT_MODEL");

    let reply = consult(
        &program,
        model.as_deref(),
        &sentence,
        Duration::from_secs(args.timeout),
    )
    .map_err(refuse)?;
    let suggested = suggestion(&reply, &sentence).map_err(refuse)?;

    // Standard error, so that standard output is the command's own and nothing else.
    eprintln!("Suggested command:");
    eprintln!();
    eprintln!("    quantumkit {}", suggested.args.join(" "));
    eprintln!();
    eprintln!("What it does: {}", suggested.what_it_does);
    eprintln!(
        "The suggestion came from the assistant program you chose. The result comes from the command."
    );

    if !(args.yes && !suggested.changes_something) {
        if args.yes {
            eprintln!("--yes does not cover a command that starts something or writes files.");
        }
        eprint!("Run it? [y/N] ");
        let _ = std::io::stderr().flush();
        let mut answer = String::new();
        // No answer, an unreadable one, or anything other than yes: do not run.
        let _ = std::io::stdin().lock().read_line(&mut answer);
        if !matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
            eprintln!();
            eprintln!("Nothing was run.");
            return Err(ExitCode::SUCCESS);
        }
    }
    eprintln!();
    Ok(suggested.args.into_iter().map(OsString::from).collect())
}
