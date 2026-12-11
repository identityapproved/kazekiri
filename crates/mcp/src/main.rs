//! kazekiri-mcp - MCP (stdio) surface over kazekiri-core for the hackbot layer.
//!
//! A deterministic protocol adapter: each tool routes to `tools::*`, which call
//! `kazekiri-core` and return JSON. No LLM. Radio-touching tools run on a
//! blocking task so they do not stall the async runtime. See agents/hackbot.md
//! "MCP surface".

mod tools;

use std::sync::{Arc, Mutex};

use rmcp::handler::server::wrapper::Parameters;
use rmcp::transport::stdio;
use rmcp::{tool, tool_handler, tool_router, ErrorData, ServerHandler, ServiceExt};
use schemars::JsonSchema;
use serde::Deserialize;

use kazekiri_core::recon::{self, Network};
use tools::WpsAttackParams;

#[derive(Clone)]
struct Kazekiri {
    /// Networks from the last `scan_networks`, keyed on by `get_recommended_attacks`.
    last_scan: Arc<Mutex<Vec<Network>>>,
}

impl Kazekiri {
    fn new() -> Self {
        Self {
            last_scan: Arc::new(Mutex::new(Vec::new())),
        }
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
struct IfaceParams {
    /// Interface name (e.g. wlan0 or a monitor vif like mon0).
    interface: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct ScanParams {
    /// Monitor-mode interface.
    interface: String,
    /// Capture seconds; airodump and wash each run this long (default 30).
    #[serde(default)]
    duration: Option<u32>,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct BssidParams {
    /// Target BSSID, as seen in the last scan.
    bssid: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct PinsParams {
    /// Target BSSID.
    bssid: String,
    /// Return all generators, not just OUI-suggested.
    #[serde(default)]
    all: bool,
    /// Target SSID (enables SSID-pattern PIN matching).
    ssid: Option<String>,
    /// Vendor name (enables vendor-specific PINs; auto-detected from OUI if omitted).
    vendor: Option<String>,
    /// Model string from WSC probe (enables model-exact PINs).
    model: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct DeauthParams {
    /// Monitor-mode interface.
    interface: String,
    /// Target BSSID.
    bssid: String,
    /// Target one client MAC; omit to broadcast.
    #[serde(default)]
    client: Option<String>,
    /// Burst count, 0 = continuous (default 15).
    #[serde(default)]
    count: Option<u32>,
}

fn ok_json(v: serde_json::Value) -> Result<String, ErrorData> {
    serde_json::to_string_pretty(&v).map_err(|e| ErrorData::internal_error(e.to_string(), None))
}

fn tool_err(msg: String) -> ErrorData {
    ErrorData::internal_error(msg, None)
}

/// Turn a `tools::ToolResult` into an MCP tool return.
fn finish(r: tools::ToolResult) -> Result<String, ErrorData> {
    match r {
        Ok(v) => ok_json(v),
        Err(e) => Err(tool_err(e)),
    }
}

fn joined<T>(r: Result<T, tokio::task::JoinError>) -> Result<T, ErrorData> {
    r.map_err(|e| tool_err(format!("tool task failed: {e}")))
}

#[tool_router]
impl Kazekiri {
    #[tool(
        description = "Probe which WPS engines are present: reaver, reaver pixie-dust support, and bully. Read-only."
    )]
    async fn check_engines(&self) -> Result<String, ErrorData> {
        ok_json(tools::check_engines())
    }

    #[tool(
        description = "Dry-run the WPS plan: the engine and cheapest-first method order that would run, without spawning anything or touching the radio. Use to confirm scope with the operator before wps_attack."
    )]
    async fn explain_plan(
        &self,
        Parameters(p): Parameters<WpsAttackParams>,
    ) -> Result<String, ErrorData> {
        finish(tools::explain_plan(&p))
    }

    #[tool(
        description = "Run the WPS attack against the named BSSID on a ready monitor interface. Returns the Outcome (bssid, essid, method, engine, pin, psk, locked, success)."
    )]
    async fn wps_attack(
        &self,
        Parameters(p): Parameters<WpsAttackParams>,
    ) -> Result<String, ErrorData> {
        finish(joined(
            tokio::task::spawn_blocking(move || tools::wps_attack(&p)).await,
        )?)
    }

    #[tool(description = "List wireless interfaces and their mode, MAC and driver.")]
    async fn list_interfaces(&self) -> Result<String, ErrorData> {
        finish(joined(
            tokio::task::spawn_blocking(tools::list_interfaces).await,
        )?)
    }

    #[tool(
        description = "Enable monitor mode on an interface (readies the radio). Returns the created monitor interface name."
    )]
    async fn enable_monitor(
        &self,
        Parameters(p): Parameters<IfaceParams>,
    ) -> Result<String, ErrorData> {
        finish(joined(
            tokio::task::spawn_blocking(move || tools::enable_monitor(&p.interface)).await,
        )?)
    }

    #[tool(description = "Disable monitor mode on a monitor interface, restoring managed mode.")]
    async fn disable_monitor(
        &self,
        Parameters(p): Parameters<IfaceParams>,
    ) -> Result<String, ErrorData> {
        finish(joined(
            tokio::task::spawn_blocking(move || tools::disable_monitor(&p.interface)).await,
        )?)
    }

    #[tool(
        description = "Scan for networks in range on a ready monitor interface (airodump-ng + wash). Stores the result so get_recommended_attacks can resolve a BSSID."
    )]
    async fn scan_networks(
        &self,
        Parameters(p): Parameters<ScanParams>,
    ) -> Result<String, ErrorData> {
        tools::validate_iface(&p.interface).map_err(tool_err)?;
        let dur = tools::clamp(p.duration.unwrap_or(30) as i64, 5, 300) as u32;
        let iface = p.interface.clone();
        let nets = joined(tokio::task::spawn_blocking(move || recon::scan(&iface, dur)).await)?
            .map_err(|e| tool_err(e.to_string()))?;
        if let Ok(mut guard) = self.last_scan.lock() {
            guard.clone_from(&nets);
        }
        ok_json(serde_json::to_value(&nets).unwrap_or_default())
    }

    #[tool(
        description = "Recommend attack vectors (cheapest first) for a BSSID from the last scan's encryption and WPS state. Run scan_networks first."
    )]
    async fn get_recommended_attacks(
        &self,
        Parameters(p): Parameters<BssidParams>,
    ) -> Result<String, ErrorData> {
        tools::validate_bssid(&p.bssid).map_err(tool_err)?;
        let guard = self
            .last_scan
            .lock()
            .map_err(|_| tool_err("scan state is poisoned".to_string()))?;
        match tools::find_by_bssid(&guard, &p.bssid) {
            Some(net) => ok_json(tools::recommend_network(net)),
            None => Err(tool_err(format!(
                "{} is not in the last scan; run scan_networks first",
                p.bssid
            ))),
        }
    }

    #[tool(
        description = "Generate ranked candidate WPS PINs for a BSSID from vendor-specific algorithms and MAC-derived arithmetic. Pure offline, no radio."
    )]
    async fn generate_pins(
        &self,
        Parameters(p): Parameters<PinsParams>,
    ) -> Result<String, ErrorData> {
        finish(tools::generate_pins(
            &p.bssid,
            p.all,
            p.ssid.as_deref(),
            p.vendor.as_deref(),
            p.model.as_deref(),
        ))
    }

    #[tool(
        description = "Deauthenticate clients from a target within the authorized scope. client targets one station; omit to broadcast."
    )]
    async fn deauth(&self, Parameters(p): Parameters<DeauthParams>) -> Result<String, ErrorData> {
        let count = p.count.unwrap_or(15);
        finish(joined(
            tokio::task::spawn_blocking(move || {
                tools::deauth(&p.interface, &p.bssid, p.client.as_deref(), count)
            })
            .await,
        )?)
    }
}

#[tool_handler(
    name = "kazekiri",
    instructions = "kazekiri wireless pentest suite. Confirm the authorized engagement scope with the operator before acting, stay within it, and honor WPS lockout back-off (do not re-hammer a locked AP). Readying the lab AP is the operator's job."
)]
impl ServerHandler for Kazekiri {}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let service = Kazekiri::new().serve(stdio()).await?;
    service.waiting().await?;
    Ok(())
}
