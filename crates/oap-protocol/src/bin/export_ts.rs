//! CLI binary exporting OAP v2 TypeScript protocol definitions via `ts-rs`.
//!
//! Usage:
//!   `export-ts [--out-dir <path>] [--check]`
//!
//! Defaults `--out-dir` to `web/src/generated`.

use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

use oap_protocol::export_typescript;

const DEFAULT_OUT_DIR: &str = "web/src/generated";

fn parse_args() -> Result<(PathBuf, bool), String> {
    let mut out_dir = PathBuf::from(DEFAULT_OUT_DIR);
    let mut check_only = false;
    let mut args = env::args().skip(1);

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--out-dir" => {
                let value = args
                    .next()
                    .ok_or_else(|| "missing path value after --out-dir".to_owned())?;
                out_dir = PathBuf::from(value);
            }
            "--check" => {
                check_only = true;
            }
            "--help" | "-h" => {
                return Err(format!(
                    "Usage: export-ts [--out-dir <path>] [--check]\nDefault --out-dir: {DEFAULT_OUT_DIR}"
                ));
            }
            unknown => {
                return Err(format!("unrecognized argument: {unknown}"));
            }
        }
    }

    Ok((out_dir, check_only))
}

fn main() -> ExitCode {
    let (out_dir, check_only) = match parse_args() {
        Ok(parsed) => parsed,
        Err(msg) => {
            eprintln!("{msg}");
            return ExitCode::from(2);
        }
    };

    match export_typescript(&out_dir, check_only) {
        Ok(report) => {
            let mode = if report.check_only {
                "verified"
            } else {
                "wrote"
            };
            println!("{mode} {} ({} bytes)", report.path.display(), report.bytes);
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}
