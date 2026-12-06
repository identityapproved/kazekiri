//! kazekiri - AP-agnostic WPS attack orchestrator.

use anyhow::Result;
use clap::{Parser, Subcommand};
use kazekiri_core::wps::{self, Outcome, WpsConfig};

#[derive(Parser)]
#[command(
    name = "kazekiri",
    version,
    about = "AP-agnostic WPS attack orchestrator"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Attack a WPS target on a ready monitor interface.
    Wps(WpsArgs),
}

#[derive(Parser)]
struct WpsArgs {
    /// Attacker interface, already in monitor mode (e.g. mon0).
    #[arg(short, long)]
    iface: String,
    /// Target BSSID. Required - kazekiri never attacks an unnamed target.
    #[arg(short, long)]
    bssid: String,
    /// Target channel.
    #[arg(short, long)]
    channel: Option<u32>,
    /// Known or partial PIN for the online attack (omit to brute).
    #[arg(short, long)]
    pin: Option<String>,
    /// Try Pixie Dust before the online PIN.
    #[arg(long)]
    pixie: bool,
    /// Force the bully engine.
    #[arg(long)]
    bully: bool,
    /// Emit the result as JSON.
    #[arg(long)]
    json: bool,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Wps(a) => run_wps(a),
    }
}

fn run_wps(a: WpsArgs) -> Result<()> {
    let cfg = WpsConfig {
        iface: a.iface,
        bssid: a.bssid,
        channel: a.channel,
        pin: a.pin,
        pixie: a.pixie,
        force_bully: a.bully,
    };

    let outcome = wps::run(&cfg)?;

    if a.json {
        println!("{}", serde_json::to_string_pretty(&outcome)?);
    } else {
        print_outcome(&outcome);
    }

    if !outcome.success {
        std::process::exit(1);
    }
    Ok(())
}

fn print_outcome(o: &Outcome) {
    println!("--- kazekiri result ---");
    if let Some(b) = &o.bssid {
        println!("bssid:  {b}");
    }
    if let Some(e) = &o.essid {
        println!("essid:  {e}");
    }
    if let Some(m) = &o.method {
        println!("method: {m:?}");
    }
    if let Some(p) = &o.pin {
        println!("pin:    {p}");
    }
    if let Some(k) = &o.psk {
        println!("psk:    {k}");
    }
    if o.locked {
        println!("note:   AP reported WPS locked");
    }
    println!(
        "result: {}",
        if o.success {
            "SUCCESS"
        } else {
            "no key recovered"
        }
    );
}
