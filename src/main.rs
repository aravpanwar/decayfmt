//! decayfmt command line entry point.
//!
//! Parses arguments, calls into the library, and prints any error. Library functions
//! return errors instead of printing them, so this is where an error reaches the user
//! and becomes a non-zero exit code.

use clap::{Parser, Subcommand};
use std::path::PathBuf;
use std::process::ExitCode;

/// The decayfmt CLI: encode source files into decaying files.
#[derive(Parser)]
#[command(
    name = "decayfmt",
    version,
    about = "A file format that decays a little every time decayfmt opens it."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

/// The subcommands decayfmt exposes.
#[derive(Subcommand)]
enum Command {
    /// Encode a source image, text, or audio file into a decayfmt file.
    Encode {
        /// Path to the source image, text, or audio file to encode.
        #[arg(long)]
        input: PathBuf,
        /// Path to write the decayfmt file to, ending in .idcy<x>, .tdcy<x>, or
        /// .adcy<x>. The instability value x is taken from this name; higher x
        /// decays faster.
        #[arg(long)]
        output: PathBuf,
    },
    /// Open a decayfmt file: corrupt it in place on disk, then display or play it.
    Open {
        /// Path to the decayfmt file to open. x is read from its extension.
        file: PathBuf,
    },
}

/// Parses the command line and runs the chosen subcommand. On error, prints the
/// typed decayfmt error and exits with a failure code; on success, exits cleanly.
fn main() -> ExitCode {
    let cli = Cli::parse();

    let result = match cli.command {
        Command::Encode { input, output } => {
            // Open sweeps on its own. Encode sweeps here too, so temp copies left by the
            // last display are deleted whichever command runs next.
            decayfmt::open::sweep_stale_view_files();
            decayfmt::encode::encode_file(&input, &output)
        }
        Command::Open { file } => decayfmt::open::open_file(&file),
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{}", error);
            ExitCode::FAILURE
        }
    }
}
