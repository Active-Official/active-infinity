//! Production CLI for Active Infinity (binary entry point).
//!
//! The argument parser and every command live in the library so the
//! parser can be fuzzed in-process (`fuzz/fuzz_targets/fuzz_cli_args.rs`,
//! INF-POLY-05); this binary only maps the result to an exit code.

use std::process::ExitCode;

fn main() -> ExitCode {
    match active_infinity_cli::run(std::env::args().skip(1).collect()) {
        Ok(()) => ExitCode::SUCCESS,
        // R2-INF-CLI-02-F3: the image was delivered and the advisory note
        // is already on stderr (best-effort); exit 3 (not 0) so a gate checking only
        // `$?` can tell unpinned verification from a pinned-key check.
        // Nothing more is printed: the note is the message.
        Err(error) if error == active_infinity_cli::UNPINNED_VERIFY => ExitCode::from(3),
        Err(error) => {
            active_infinity_cli::note_stderr(&format!("error: {error}"));
            ExitCode::from(if error.starts_with("usage:") { 2 } else { 1 })
        }
    }
}
