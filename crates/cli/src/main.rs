//! kazekiri - AP-agnostic WPS attack orchestrator.

use anyhow::Result;
use clap::{Parser, Subcommand};
use kazekiri_core::recon::Network;
use kazekiri_core::wps::{self, Outcome, WpsConfig};
use kazekiri_core::{deauth, iface, pins, recommend, vendor};

#[derive(Parser)]
#[command(
    name = "kazekiri",
    version,
    about = "AP-agnostic WPS attack orchestrator"
)]
struct Cli {
    /// Run a one-shot subcommand; omit to open the TUI (kazekiri's main mode).
    #[command(subcommand)]
    cmd: Option<Cmd>,
    /// TUI only: use built-in demo data (no radio or root needed).
    #[arg(long, global = true)]
    demo: bool,
}

#[derive(Subcommand)]
enum Cmd {
    /// Attack a WPS target on a ready monitor interface.
    Wps(WpsArgs),
    /// List wireless interfaces.
    Interfaces {
        /// Emit JSON.
        #[arg(long)]
        json: bool,
    },
    /// Ready the radio: create a mon0 vif on the interface and randomize its MAC.
    MonUp {
        #[arg(short, long)]
        iface: String,
        /// Keep the burned-in MAC (skip randomization).
        #[arg(long)]
        keep_mac: bool,
    },
    /// Remove the mon0 vif and restore the interface (and its MAC).
    MonDown {
        #[arg(short, long)]
        iface: String,
        /// Keep the current MAC (skip restoring the burned-in one).
        #[arg(long)]
        keep_mac: bool,
    },
    /// Scan for networks in range on a ready monitor interface.
    Scan {
        #[arg(short, long)]
        iface: String,
        /// Capture seconds (airodump and wash each run this long).
        #[arg(short, long, default_value_t = 30)]
        duration: u32,
        #[arg(long)]
        json: bool,
    },
    /// Recommend attack vectors for a network's encryption and WPS state.
    Recommend {
        /// Privacy/encryption string, e.g. WPA2, WEP, OPN.
        #[arg(short, long)]
        encryption: String,
        /// Target exposes WPS.
        #[arg(long)]
        wps: bool,
        /// Associated client count.
        #[arg(long, default_value_t = 0)]
        clients: u32,
        #[arg(long)]
        json: bool,
    },
    /// Print ranked candidate PINs for a BSSID (native wpspin -A).
    Pins {
        #[arg(short, long)]
        bssid: String,
        /// Show all generators, not just OUI-suggested.
        #[arg(short, long)]
        all: bool,
        /// Show only the vendor match, skip non-matching algorithmic.
        #[arg(long)]
        vendor_only: bool,
        #[arg(long)]
        json: bool,
        /// Target SSID for SSID-pattern PIN matching.
        #[arg(short, long)]
        ssid: Option<String>,
        /// Vendor name override (auto-detected from OUI if omitted).
        #[arg(long)]
        vendor: Option<String>,
        /// Router model string for model-exact PINs.
        #[arg(short, long)]
        model: Option<String>,
    },
    /// Deauthenticate clients from a target (within authorized scope).
    Deauth {
        #[arg(short, long)]
        iface: String,
        #[arg(short, long)]
        bssid: String,
        /// Target one client; omit to broadcast.
        #[arg(short, long)]
        client: Option<String>,
        /// Burst count (0 = continuous).
        #[arg(short = 'n', long, default_value_t = 15)]
        count: u32,
    },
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
    /// Skip Pixie Dust (tried first by default).
    #[arg(long)]
    no_pixie: bool,
    /// Stop at the recovered PIN; skip the extra exchange that reads the PSK.
    #[arg(long)]
    pin_only: bool,
    /// Force the bully engine.
    #[arg(long)]
    bully: bool,
    /// Skip the computed-candidate-PIN phase.
    #[arg(long)]
    no_pin_prediction: bool,
    /// Cap the number of candidate PINs tested.
    #[arg(long)]
    pin_limit: Option<u32>,
    /// Emit the result as JSON.
    #[arg(long)]
    json: bool,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let Some(cmd) = cli.cmd else {
        return kazekiri_tui::run(kazekiri_tui::Opts {
            demo: cli.demo,
            ..Default::default()
        })
        .map_err(|e| anyhow::anyhow!("{e:#}"));
    };
    dispatch(cmd)
}

fn dispatch(cmd: Cmd) -> Result<()> {
    match cmd {
        Cmd::Wps(a) => run_wps(a),
        Cmd::Interfaces { json } => run_interfaces(json),
        Cmd::MonUp { iface, keep_mac } => run_mon_up(&iface, keep_mac),
        Cmd::MonDown { iface, keep_mac } => run_mon_down(&iface, keep_mac),
        Cmd::Scan {
            iface,
            duration,
            json,
        } => run_scan(&iface, duration, json),
        Cmd::Recommend {
            encryption,
            wps,
            clients,
            json,
        } => run_recommend(&encryption, wps, clients, json),
        Cmd::Pins {
            bssid,
            all,
            vendor_only,
            json,
            ssid,
            vendor,
            model,
        } => run_pins(
            &bssid,
            all,
            vendor_only,
            json,
            ssid.as_deref(),
            vendor.as_deref(),
            model.as_deref(),
        ),
        Cmd::Deauth {
            iface,
            bssid,
            client,
            count,
        } => run_deauth(&iface, &bssid, client.as_deref(), count),
    }
}

fn run_interfaces(json: bool) -> Result<()> {
    let ifaces = iface::list()?;
    if json {
        println!("{}", serde_json::to_string_pretty(&ifaces)?);
    } else {
        for i in &ifaces {
            println!(
                "{:<12} {:<9} {} {}",
                i.name,
                i.mode.as_deref().unwrap_or("?"),
                i.mac.as_deref().unwrap_or("--:--"),
                i.driver.as_deref().unwrap_or("")
            );
        }
    }
    Ok(())
}

fn run_mon_up(iface: &str, keep_mac: bool) -> Result<()> {
    let mon = iface::enable_monitor(iface, keep_mac)?;
    println!("monitor vif {mon} is up on {iface} (base left down)");
    Ok(())
}

fn run_mon_down(iface: &str, keep_mac: bool) -> Result<()> {
    iface::disable_monitor(iface, keep_mac)?;
    println!("monitor vif removed; {iface} restored");
    Ok(())
}

fn run_scan(iface: &str, duration: u32, json: bool) -> Result<()> {
    let networks = kazekiri_core::recon::scan(iface, duration)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&networks)?);
    } else {
        for n in &networks {
            print_network(n);
        }
    }
    Ok(())
}

fn print_network(n: &Network) {
    println!(
        "{}  ch {:<3} {:<4} pwr {:<4} wps {} clients {}  {}",
        n.bssid,
        n.channel.map_or_else(|| "?".into(), |c| c.to_string()),
        n.encryption,
        n.power.map_or_else(|| "?".into(), |p| p.to_string()),
        if n.wps { "yes" } else { "no" },
        n.clients,
        n.essid,
    );
}

fn run_recommend(encryption: &str, wps: bool, clients: u32, json: bool) -> Result<()> {
    let net = Network {
        encryption: encryption.to_string(),
        wps,
        clients,
        ..Default::default()
    };
    let recs = recommend::recommend(&net);
    if json {
        println!("{}", serde_json::to_string_pretty(&recs)?);
    } else {
        for r in &recs {
            println!("{:?}: {}", r.vector, r.note);
        }
    }
    Ok(())
}

fn run_pins(
    bssid: &str,
    all: bool,
    vendor_only: bool,
    json: bool,
    ssid: Option<&str>,
    vendor_name: Option<&str>,
    model: Option<&str>,
) -> Result<()> {
    // Use tiered generation when any context is available.
    let candidates = if ssid.is_some() || vendor_name.is_some() || model.is_some() {
        pins::generate_tiered(bssid, ssid, vendor_name, model)
    } else if all {
        pins::generate_all(bssid)
    } else {
        let tiered = pins::generate_tiered(bssid, None, None, None);
        if tiered.is_empty() {
            let mut c = pins::generate_suggested(bssid);
            if let Some((_, bytes)) = pins::parse_bssid(bssid) {
                let oui = [bytes[0], bytes[1], bytes[2]];
                let vend = vendor::lookup(&oui);
                if vendor_only && vend.is_none() {
                    c.clear();
                }
                vendor::reorder_by_vendor(&mut c, vend);
            }
            c
        } else {
            tiered
        }
    };

    // Show vendor info
    if !json {
        if let Some((_, bytes)) = pins::parse_bssid(bssid) {
            let oui = [bytes[0], bytes[1], bytes[2]];
            if let Some(v) = vendor::lookup(&oui) {
                eprintln!("vendor: {v}");
            }
        }
    }

    if json {
        println!("{}", serde_json::to_string_pretty(&candidates)?);
    } else {
        if candidates.is_empty() {
            println!("no candidate PINs (try --all)");
        }
        for c in &candidates {
            println!(
                "{:<10} {}",
                if c.pin.is_empty() { "(empty)" } else { &c.pin },
                c.source
            );
        }
    }
    Ok(())
}

fn run_deauth(iface: &str, bssid: &str, client: Option<&str>, count: u32) -> Result<()> {
    deauth::run(iface, bssid, client, count)?;
    Ok(())
}

fn run_wps(a: WpsArgs) -> Result<()> {
    let cfg = WpsConfig {
        iface: a.iface,
        bssid: a.bssid,
        channel: a.channel,
        pin: a.pin,
        pixie: !a.no_pixie,
        pin_only: a.pin_only,
        force_bully: a.bully,
        no_pin_prediction: a.no_pin_prediction,
        pin_limit: a.pin_limit,
        essid: None,
        vendor: None,
        model: None,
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
