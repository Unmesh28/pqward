//! `cbom merge`: combine cryptographic inventories into one.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Args, Subcommand};
use pqward_core::{merge_inventories, parse_inventory, InventorySource};

use crate::cbom::serial_number;
use crate::sdk_cmd::{finish, unusable, write_output, Unusable};

/// The most one inventory file may hold.
const INPUT_LIMIT: u64 = 64 * 1024 * 1024;

#[derive(Subcommand)]
pub enum CbomCommand {
    /// Combine inventories into one, for example a network scan with a source-code scan.
    ///
    /// `scan --cbom` lists what your servers negotiate. A source-code scanner
    /// such as CBOMkit lists what your code calls. This puts both in one
    /// CycloneDX 1.6 file. Entries are combined by their reference, never by
    /// name; if two files use one reference for different things, nothing is
    /// merged and the reference is named.
    Merge(MergeArgs),
}

#[derive(Args)]
pub struct MergeArgs {
    /// Two or more CycloneDX 1.6 inventories, as JSON files of at most 64 MiB.
    #[arg(value_name = "FILE", required = true, num_args = 2..)]
    files: Vec<PathBuf>,
    /// Write the merged inventory to this file instead of standard output.
    #[arg(long, value_name = "FILE")]
    out: Option<PathBuf>,
}

pub fn cbom(command: CbomCommand) -> ExitCode {
    let CbomCommand::Merge(args) = command;
    finish(merge(&args))
}

/// Read one file, refusing it before or while reading if it is over the limit.
fn read_inventory(path: &Path) -> Result<InventorySource, Unusable> {
    let cannot_read =
        |error: std::io::Error| unusable(format!("cannot read {}: {error}", path.display()));
    let too_large = || {
        unusable(format!(
            "{} is larger than 64 MiB, the most this command reads; nothing was merged",
            path.display()
        ))
    };
    let file = std::fs::File::open(path).map_err(cannot_read)?;
    if file.metadata().map_err(cannot_read)?.len() > INPUT_LIMIT {
        return Err(too_large());
    }
    // The size above is only what the file system says. This is the limit.
    let mut bytes = Vec::new();
    file.take(INPUT_LIMIT + 1)
        .read_to_end(&mut bytes)
        .map_err(cannot_read)?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > INPUT_LIMIT {
        return Err(too_large());
    }
    // The file's name without its directory: it goes into the merged document.
    let name = path.file_name().map_or_else(
        || path.display().to_string(),
        |name| name.to_string_lossy().into_owned(),
    );
    parse_inventory(&name, &bytes).map_err(unusable)
}

fn merge(args: &MergeArgs) -> Result<ExitCode, Unusable> {
    let sources = args
        .files
        .iter()
        .map(|path| read_inventory(path))
        .collect::<Result<Vec<_>, _>>()?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| i64::try_from(elapsed.as_secs()).ok())
        .unwrap_or(0);
    let merged = merge_inventories(
        &sources,
        env!("CARGO_PKG_VERSION"),
        &serial_number(),
        &pqward_core::rfc3339_utc(now),
    )
    .map_err(unusable)?;
    let mut text = serde_json::to_string_pretty(&merged.document)
        .map_err(|error| unusable(format!("could not write the inventory: {error}")))?;
    text.push('\n');
    write_output(args.out.as_deref(), text.as_bytes())?;
    for note in &merged.notes {
        eprintln!("pqward: note: {note}");
    }
    Ok(ExitCode::SUCCESS)
}
