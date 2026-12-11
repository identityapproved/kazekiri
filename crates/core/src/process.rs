//! Running a child tool: spawn it, echo its output live, and capture the text
//! for scraping.

use anyhow::{bail, Context, Result};
use std::io::{BufRead, BufReader, Read};
use std::process::{Command, ExitStatus, Stdio};
use std::thread;

/// Spawn `bin args`, stream stdout and stderr to our stderr as they arrive, and
/// return the exit status plus the combined captured text. Blocks until exit.
fn run(bin: &str, args: &[String]) -> Result<(ExitStatus, String)> {
    let mut child = Command::new(bin)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("failed to spawn {bin}"))?;

    let stdout = child.stdout.take().context("no stdout pipe")?;
    let stderr = child.stderr.take().context("no stderr pipe")?;

    let out = thread::spawn(move || drain(stdout));
    let err = thread::spawn(move || drain(stderr));

    let out_text = out.join().unwrap_or_default();
    let err_text = err.join().unwrap_or_default();
    let status = child.wait().context("waiting for child failed")?;

    Ok((status, format!("{out_text}{err_text}")))
}

/// Spawn `bin args`, stream output live, and return the combined captured text.
/// The exit status is ignored - callers scrape the text (reaver, airodump).
pub fn run_streaming(bin: &str, args: &[String]) -> Result<String> {
    Ok(run(bin, args)?.1)
}

/// Like [`run_streaming`], but fail if the child exits non-zero. For setup
/// steps (ip / iw / macchanger) where a silent failure would leave a broken or
/// non-stealth radio.
pub fn run_checked(bin: &str, args: &[String]) -> Result<String> {
    let (status, text) = run(bin, args)?;
    if !status.success() {
        bail!("{bin} exited with {status}");
    }
    Ok(text)
}

/// Read a pipe line by line, echo each to our stderr, and return the whole text.
fn drain<R: Read>(r: R) -> String {
    let mut buf = String::new();
    for line in BufReader::new(r).lines().map_while(Result::ok) {
        eprintln!("{line}");
        buf.push_str(&line);
        buf.push('\n');
    }
    buf
}
