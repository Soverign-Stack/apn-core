//! APN Node - Alpha Protocol Network node
//!
//! Usage:
//!   apn_node [run] [OPTIONS]        Run the node (default)
//!   apn_node status                 Node id, relay connection, last heartbeat
//!   apn_node claim-code             Show the claim code for the Dashboard
//!   apn_node identity show-phrase   Show the recovery phrase
//!   apn_node identity import        Replace the identity (phrase read from stdin)
//!   apn_node link <...>             Encrypted messages between paired nodes
//!   apn_node control-token          Token for the local control API (--control)
//!
//! The recovery phrase is shown once, when the identity is created, and only
//! on an interactive terminal. It is never printed on a normal start.

use std::{
    env,
    io::{BufRead, IsTerminal, Write},
    time::Duration,
};

use alpha_protocol_core::{
    claim::{self, ClaimRecord},
    control,
    heartbeat::{Capabilities, Hardware, Heartbeat, HEARTBEAT_INTERVAL_SECS},
    identity::NodeIdentity,
    identity_storage, link,
    relay::{subjects, NatsRelay, RelayConfig, RelayEvent},
    status::{self, NodeStatus, RelayState},
};
use tokio::sync::mpsc;

/// Options for `apn_node run`.
struct RunOptions {
    /// `--relay`; overrides `APN_RELAY_URL`
    relay_url: Option<String>,
    heartbeat_interval: u64,
    enable_heartbeat: bool,
    device_name: Option<String>,
    /// `--share-hardware` / `APN_SHARE_HARDWARE=1`: also send hostname and
    /// hardware details. Off by default.
    share_hardware: bool,
    capabilities: Capabilities,
    control_addr: Option<std::net::SocketAddr>,
}

fn env_flag(name: &str) -> bool {
    matches!(
        env::var(name)
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase()
            .as_str(),
        "1" | "true" | "yes" | "on"
    )
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let mut args: Vec<String> = env::args().collect();

    // Subcommands that only read or change local files: quiet logging, no network.
    match args.get(1).map(String::as_str) {
        Some("identity") => {
            init_logging("warn");
            return identity_command(&args[2..]);
        }
        Some("claim-code") => {
            init_logging("warn");
            return claim_code_command();
        }
        Some("status") => {
            init_logging("warn");
            return status_command();
        }
        Some("control-token") => {
            init_logging("warn");
            println!("{}", control::load_or_create_token()?);
            return Ok(());
        }
        Some("link") => {
            init_logging("warn,async_nats=error");
            return link_command(&args[2..]).await;
        }
        Some("run") => {
            args.remove(1);
        }
        _ => {}
    }

    let mut opts = RunOptions {
        relay_url: None,
        heartbeat_interval: HEARTBEAT_INTERVAL_SECS,
        enable_heartbeat: true,
        device_name: env::var("APN_NODE_NAME")
            .ok()
            .filter(|s| !s.trim().is_empty()),
        share_hardware: env_flag("APN_SHARE_HARDWARE"),
        capabilities: Capabilities::ALL,
        control_addr: env::var(control::ENV_CONTROL_ADDR)
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(|s| s.trim().parse())
            .transpose()
            .map_err(|e| anyhow::anyhow!("{}: {}", control::ENV_CONTROL_ADDR, e))?,
    };

    let value = |args: &[String], i: usize| -> anyhow::Result<String> {
        args.get(i + 1)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("{} requires a value", args[i]))
    };

    let mut ignored_p2p_flag = false;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--relay" => {
                opts.relay_url = Some(value(&args, i)?);
                i += 2;
            }
            "--heartbeat-interval" => {
                opts.heartbeat_interval = value(&args, i)?.parse()?;
                anyhow::ensure!(
                    opts.heartbeat_interval >= 1,
                    "--heartbeat-interval must be at least 1"
                );
                i += 2;
            }
            "--no-heartbeat" => {
                opts.enable_heartbeat = false;
                i += 1;
            }
            "--name" => {
                opts.device_name = Some(value(&args, i)?);
                i += 2;
            }
            "--share-hardware" => {
                opts.share_hardware = true;
                i += 1;
            }
            "--control" => {
                opts.control_addr = Some(value(&args, i)?.parse().map_err(|e| {
                    anyhow::anyhow!("--control needs an address like 127.0.0.1:7345 ({})", e)
                })?);
                i += 2;
            }
            "--capabilities" => {
                opts.capabilities =
                    Capabilities::parse_list(&value(&args, i)?).map_err(anyhow::Error::msg)?;
                i += 2;
            }
            // Peer-to-peer transport is not part of this build. Accept the old
            // flags so existing scripts keep working, and say so.
            "--port" | "--bootstrap" => {
                value(&args, i)?;
                ignored_p2p_flag = true;
                i += 2;
            }
            "--import" => {
                // A phrase on the command line ends up in shell history and in
                // the process list. Refuse it.
                anyhow::bail!(
                    "--import is no longer accepted. Run `apn_node identity import` and enter the phrase when asked."
                );
            }
            "--new" => {
                // Kept for old scripts: a new identity is only ever created
                // when none exists.
                i += 1;
            }
            "--version" | "-V" => {
                println!("apn_node {}", env!("CARGO_PKG_VERSION"));
                return Ok(());
            }
            "--help" | "-h" => {
                print_help();
                return Ok(());
            }
            other => {
                eprintln!("Unknown option: {}\n", other);
                print_help();
                std::process::exit(2);
            }
        }
    }

    init_logging("info,async_nats=warn");
    if ignored_p2p_flag {
        tracing::warn!(
            "--port/--bootstrap are ignored: this build has no peer-to-peer transport, \
             it talks to the relay only"
        );
    }

    run(opts).await
}

async fn run(opts: RunOptions) -> anyhow::Result<()> {
    // Load or create identity (with persistence)
    let (identity, identity_created) = identity_storage::load_or_create()?;
    if identity_created {
        announce_new_identity(&identity)?;
    }
    let node_id = identity.short_id();

    // Claim code: created once, kept with the identity, only its hash is sent.
    let (claim, claim_created) = claim::load_or_create(&node_id)?;
    if claim_created {
        announce_new_claim_code(&claim);
    }
    let claim_hash = claim.code.hash();

    let mut relay_config = RelayConfig::from_env(&node_id)?;
    if let Some(url) = &opts.relay_url {
        relay_config.url = url.clone();
    }

    tracing::info!(
        "APN node {} v{} starting",
        node_id,
        env!("CARGO_PKG_VERSION")
    );

    let (relay_tx, mut relay_rx) = mpsc::unbounded_channel::<RelayEvent>();
    let mut relay = NatsRelay::new(relay_config, relay_tx);

    // Status file read by `apn_node status`.
    let mut node_status = NodeStatus::new(
        &node_id,
        &relay.display_url(),
        opts.heartbeat_interval,
        now_unix(),
    );
    save_status(&node_status);

    // Returns immediately; the connection comes up (and comes back) in the
    // background. A relay that is down does not stop the node from starting.
    relay.connect().await?;

    // Encrypted link inbox. The subscription is kept across reconnects by the
    // client. Peers are re-read for every message so `apn_node link add`
    // takes effect without a restart.
    let link_subject = link::inbox_subject(&node_id);
    let mut link_sub = relay.subscribe(&link_subject).await?;
    let mut link_replay = link::ReplayGuard::default();
    tracing::info!("Link inbox: {}", link_subject);

    if let Some(addr) = opts.control_addr {
        let (id, r) = (identity.clone(), relay.clone_for_listener());
        tokio::spawn(async move {
            if let Err(e) = control::serve(addr, id, r).await {
                tracing::error!("Control API stopped: {:#}", e);
            }
        });
    }

    let mut ticker = tokio::time::interval(Duration::from_secs(opts.heartbeat_interval));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    ticker.tick().await; // the first tick fires at once; the connect event sends the first message

    let mut announced = false;
    let shutdown = shutdown_signal();
    tokio::pin!(shutdown);

    loop {
        tokio::select! {
            Some(event) = relay_rx.recv() => {
                match event {
                    RelayEvent::Connected => {
                        node_status.set_relay_state(RelayState::Connected, now_unix());
                        // First connection: announce on apn.discovery.
                        // Later reconnects: send a heartbeat straight away.
                        let subject = if announced { subjects::HEARTBEAT } else { subjects::DISCOVERY };
                        match publish_presence(&relay, &identity, &opts, &claim_hash, subject).await {
                            Ok(()) => {
                                announced = true;
                                node_status.record_heartbeat(subject, now_unix());
                                ticker.reset();
                            }
                            Err(e) => tracing::warn!("Could not publish to {}: {:#}", subject, e),
                        }
                    }
                    RelayEvent::Disconnected => {
                        node_status.set_relay_state(RelayState::Disconnected, now_unix());
                    }
                    RelayEvent::Error(e) => {
                        node_status.last_relay_error = Some(e);
                        node_status.updated_at = now_unix();
                    }
                    RelayEvent::MessageReceived { .. } => {}
                }
                save_status(&node_status);
            }
            _ = ticker.tick() => {
                if !opts.enable_heartbeat {
                    // keep the status file fresh, send nothing
                } else if !relay.is_connected() {
                    tracing::debug!("Heartbeat skipped: relay not connected");
                } else {
                    let subject = if announced { subjects::HEARTBEAT } else { subjects::DISCOVERY };
                    match publish_presence(&relay, &identity, &opts, &claim_hash, subject).await {
                        Ok(()) => {
                            announced = true;
                            node_status.record_heartbeat(subject, now_unix());
                        }
                        Err(e) => tracing::warn!("Heartbeat failed: {:#}", e),
                    }
                }
                node_status.updated_at = now_unix();
                save_status(&node_status);
            }
            Some(msg) = futures::StreamExt::next(&mut link_sub) => {
                handle_link_message(&identity, &mut link_replay, &msg.payload);
            }
            _ = &mut shutdown => {
                tracing::info!("Shutting down");
                break;
            }
        }
    }

    let _ = relay.disconnect().await;
    node_status.set_relay_state(RelayState::Stopped, now_unix());
    save_status(&node_status);
    Ok(())
}

fn handle_link_message(identity: &NodeIdentity, replay: &mut link::ReplayGuard, raw: &[u8]) {
    let peers = match link::PeerBook::load() {
        Ok(p) => p,
        Err(e) => {
            tracing::warn!("Link message dropped: cannot read peers: {:#}", e);
            return;
        }
    };
    match link::open(identity, &peers, replay, raw, now_unix()) {
        Ok(opened) => {
            tracing::info!(
                "Link message {} from {} ({})",
                opened.message.kind,
                opened.from,
                if opened.from_label.is_empty() {
                    "-"
                } else {
                    &opened.from_label
                }
            );
            if let Err(e) = link::append_inbox(&opened) {
                tracing::warn!("Could not store link message: {:#}", e);
            }
        }
        Err(e) => tracing::warn!("Link message refused: {}", e),
    }
}

async fn link_command(args: &[String]) -> anyhow::Result<()> {
    let usage = "Usage:\n  \
        apn_node link key                              This node's pairing line (give it to the peer)\n  \
        apn_node link add <node_id> <public_key> [label]  Pair with a node\n  \
        apn_node link remove <node_id>\n  \
        apn_node link list\n  \
        apn_node link send <node_id> <text...>         Send an encrypted message\n  \
        apn_node link inbox [N]                        Last N received messages (default 20)";
    let need_identity = || -> anyhow::Result<NodeIdentity> {
        identity_storage::load_identity()?.ok_or_else(|| {
            anyhow::anyhow!("No identity yet. Start the node once (apn_node run), then try again.")
        })
    };
    match args.first().map(String::as_str) {
        Some("key") => {
            println!("{}", link::pairing_line(&need_identity()?));
        }
        Some("add") if args.len() >= 3 => {
            let me = need_identity()?;
            anyhow::ensure!(args[1] != me.short_id(), "That is this node's own id.");
            let mut book = link::PeerBook::load()?;
            book.add(&args[1], &args[2], &args[3..].join(" "), now_unix())?;
            book.save()?;
            println!("Paired with {}. It must also add this node:", args[1]);
            println!("  apn_node link add {}", link::pairing_line(&me));
        }
        Some("remove") if args.len() == 2 => {
            let mut book = link::PeerBook::load()?;
            anyhow::ensure!(book.remove(&args[1]), "{} is not paired", args[1]);
            book.save()?;
            println!("Removed {}", args[1]);
        }
        Some("list") => {
            let book = link::PeerBook::load()?;
            if book.peers.is_empty() {
                println!("No paired nodes.");
            }
            for p in &book.peers {
                println!("{}  {}  {}", p.node_id, &p.public_key[..16], p.label);
            }
        }
        Some("send") if args.len() >= 3 => {
            let identity = need_identity()?;
            let book = link::PeerBook::load()?;
            let peer = book.get(&args[1]).ok_or_else(|| {
                anyhow::anyhow!("{} is not paired (apn_node link add ...)", args[1])
            })?;
            let message = link::LinkMessage {
                kind: "text".into(),
                body: serde_json::Value::String(args[2..].join(" ")),
            };
            let envelope = link::seal(&identity, peer, &message, now_unix())?;

            let (tx, mut rx) = mpsc::unbounded_channel::<RelayEvent>();
            let mut relay = NatsRelay::new(RelayConfig::from_env(&identity.short_id())?, tx);
            relay.connect().await?;
            let connected = tokio::time::timeout(Duration::from_secs(15), async {
                while let Some(ev) = rx.recv().await {
                    if matches!(ev, RelayEvent::Connected) {
                        return true;
                    }
                }
                false
            })
            .await
            .unwrap_or(false);
            anyhow::ensure!(
                connected,
                "Could not reach the relay {}",
                relay.display_url()
            );
            relay
                .publish(
                    &link::inbox_subject(&peer.node_id),
                    &serde_json::to_vec(&envelope)?,
                )
                .await?;
            relay.flush().await?;
            let _ = relay.disconnect().await;
            println!("Sent to {} (message {})", peer.node_id, envelope.id);
        }
        Some("inbox") => {
            let n: usize = args.get(1).map(|s| s.parse()).transpose()?.unwrap_or(20);
            let path = link::inbox_path()?;
            let text = std::fs::read_to_string(&path).unwrap_or_default();
            let lines: Vec<&str> = text.lines().collect();
            for line in &lines[lines.len().saturating_sub(n)..] {
                match serde_json::from_str::<link::Opened>(line) {
                    Ok(m) => {
                        let body = match &m.message.body {
                            serde_json::Value::String(s) => s.clone(),
                            other => other.to_string(),
                        };
                        let who = if m.from_label.is_empty() {
                            m.from.clone()
                        } else {
                            format!("{} ({})", m.from_label, m.from)
                        };
                        let when = chrono::DateTime::from_timestamp(m.ts, 0)
                            .map(|t| t.format("%Y-%m-%d %H:%M:%S UTC").to_string())
                            .unwrap_or_default();
                        println!("{}  {}  [{}] {}", when, who, m.message.kind, body);
                    }
                    Err(_) => continue,
                }
            }
        }
        _ => {
            eprintln!("{}", usage);
            std::process::exit(2);
        }
    }
    Ok(())
}

fn now_unix() -> i64 {
    chrono::Utc::now().timestamp()
}

/// The status file is a convenience: failing to write it must not stop the node.
fn save_status(status: &NodeStatus) {
    if let Err(e) = status.save() {
        tracing::debug!("Could not write status file: {:#}", e);
    }
}

/// `apn_node status`: node id, relay connection, last heartbeat, claim code.
/// Exit code 0 when the node is running and connected, 1 otherwise.
fn status_command() -> anyhow::Result<()> {
    let now = now_unix();
    let data_dir = identity_storage::get_config_dir()?;

    let Some(identity) = identity_storage::load_identity()? else {
        println!("Node:            no identity yet in {}", data_dir.display());
        println!("                 Start the node once to create one.");
        std::process::exit(1);
    };
    let node_id = identity.short_id();
    let ago = |t: i64| format!("{} ago", status::format_duration(now - t));

    println!(
        "Node:            {} (apn_node v{})",
        node_id,
        env!("CARGO_PKG_VERSION")
    );

    let node_status = status::load()?.filter(|s| s.node_id == node_id);
    let mut healthy = false;
    match &node_status {
        None => {
            println!("Node process:    NOT RUNNING (it has never run with this identity)");
            println!("Relay:           not connected");
            println!("Last heartbeat:  none sent yet");
        }
        Some(s) => {
            let alive = s.process_alive(now);
            if alive {
                println!(
                    "Node process:    running (pid {}, up {})",
                    s.pid,
                    status::format_duration(now - s.started_at)
                );
                println!(
                    "Relay:           {} - {} (for {})",
                    s.relay_state.label(),
                    s.relay_url,
                    status::format_duration(now - s.relay_state_since)
                );
                if s.relay_state != RelayState::Connected {
                    if let Some(err) = &s.last_relay_error {
                        println!("                 last error: {}", err);
                    }
                }
                healthy = s.relay_state == RelayState::Connected;
            } else {
                println!(
                    "Node process:    NOT RUNNING (last seen {})",
                    ago(s.updated_at)
                );
                println!("Relay:           not connected - {}", s.relay_url);
            }
            match (s.last_heartbeat_at, &s.last_heartbeat_subject) {
                (Some(t), Some(subject)) => println!(
                    "Last heartbeat:  {} on {} ({} sent since start, one every {} s)",
                    ago(t),
                    subject,
                    s.heartbeats_sent,
                    s.heartbeat_interval_secs
                ),
                _ => println!("Last heartbeat:  none sent yet"),
            }
        }
    }

    match claim::load(&node_id)? {
        Some(record) => {
            let created = chrono::DateTime::<chrono::Utc>::from_timestamp(record.created_at, 0)
                .map(|t| t.format("%Y-%m-%d").to_string())
                .unwrap_or_default();
            println!(
                "Claim code:      created {} - show it with `apn_node claim-code`",
                created
            );
            println!(
                "                 Whether the node has been claimed is shown in the Dashboard,"
            );
            println!("                 the node itself is not told.");
        }
        None => {
            println!(
                "Claim code:      not created yet - run `apn_node claim-code` or start the node"
            );
        }
    }

    if !healthy {
        std::process::exit(1);
    }
    Ok(())
}

/// Publish a signed heartbeat to `subject` and wait until the relay has it.
async fn publish_presence(
    relay: &NatsRelay,
    identity: &NodeIdentity,
    opts: &RunOptions,
    claim_hash: &str,
    subject: &str,
) -> anyhow::Result<()> {
    // Hostname and hardware leave the machine only on explicit opt-in.
    let hardware = if opts.share_hardware {
        Some(Hardware {
            hostname: alpha_protocol_core::resources::get_hostname(),
            resources: alpha_protocol_core::resources::collect_resources()
                .await
                .ok(),
        })
    } else {
        None
    };

    let heartbeat = Heartbeat::new_signed(
        identity,
        chrono::Utc::now().timestamp(),
        claim_hash,
        opts.capabilities,
        opts.device_name.clone(),
        hardware,
    );
    relay
        .publish(subject, &serde_json::to_vec(&heartbeat)?)
        .await?;
    relay.flush().await?;
    tracing::debug!("Published signed heartbeat to {}", subject);
    Ok(())
}

/// Resolves on Ctrl+C or SIGTERM (what systemd sends on stop).
async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        match signal(SignalKind::terminate()) {
            Ok(mut term) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = term.recv() => {}
                }
            }
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

fn init_logging(level: &str) {
    let filter = tracing_subscriber::EnvFilter::try_from_env("APN_LOG")
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(level));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .init();
}

/// Called exactly once per identity, right after it was created.
///
/// The phrase is shown only on an interactive terminal. When the node is
/// started by a service manager, stdout is a log, so the phrase is not
/// written there; the operator is pointed at `identity show-phrase` instead.
fn announce_new_identity(identity: &NodeIdentity) -> anyhow::Result<()> {
    if std::io::stdout().is_terminal() {
        println!();
        println!("A new node identity was created: {}", identity.short_id());
        println!();
        println!("RECOVERY PHRASE (shown only this once, write it down and keep it private):");
        println!();
        println!("    {}", identity.mnemonic_phrase());
        println!();
        println!("Anyone with this phrase can impersonate this node.");
        println!("To see it again later: apn_node identity show-phrase");
        println!();
    } else {
        tracing::info!(
            "New node identity {} created. The recovery phrase is not written to logs; \
             run `apn_node identity show-phrase` as the node's user to see it.",
            identity.short_id()
        );
    }
    Ok(())
}

/// Called once, right after the claim code was created. Like the recovery
/// phrase, the code is printed only on an interactive terminal, never into a
/// service log.
fn announce_new_claim_code(claim: &ClaimRecord) {
    if std::io::stdout().is_terminal() {
        println!();
        println!("CLAIM CODE:  {}", claim.code.display());
        println!();
        println!(
            "Sign in to the Dashboard and enter this code to add the node to your organization."
        );
        println!("Keep it private. To see it again: apn_node claim-code");
        println!();
    } else {
        tracing::info!(
            "A claim code was created. It is not written to logs; \
             run `apn_node claim-code` as the node's user to see it."
        );
    }
}

fn claim_code_command() -> anyhow::Result<()> {
    let Some(identity) = identity_storage::load_identity()? else {
        anyhow::bail!(
            "No identity found in {}. Start the node once, then run this again.",
            identity_storage::get_config_dir()?.display()
        );
    };
    let (claim, _) = claim::load_or_create(&identity.short_id())?;
    eprintln!("Node {}", identity.short_id());
    eprintln!("Claim code (enter it in the Dashboard; keep it private):");
    println!("{}", claim.code.display());
    Ok(())
}

fn identity_command(args: &[String]) -> anyhow::Result<()> {
    match args.first().map(String::as_str) {
        Some("show-phrase") => {
            let Some(identity) = identity_storage::load_identity()? else {
                anyhow::bail!(
                    "No identity found in {}. Start the node once to create one.",
                    identity_storage::get_config_dir()?.display()
                );
            };
            eprintln!("Node {}", identity.short_id());
            eprintln!(
                "Recovery phrase (keep it private; anyone with it can impersonate this node):"
            );
            println!("{}", identity.mnemonic_phrase());
            Ok(())
        }
        Some("import") => {
            let force = args.iter().any(|a| a == "--force");
            if identity_storage::load_identity()?.is_some() && !force {
                anyhow::bail!(
                    "An identity already exists. Re-run with `identity import --force` to replace it \
                     (the old identity file is kept as node_identity.json.backup)."
                );
            }
            if std::io::stdin().is_terminal() {
                eprint!("Enter the recovery phrase, then press Enter: ");
                std::io::stderr().flush().ok();
            }
            let mut phrase = String::new();
            std::io::stdin().lock().read_line(&mut phrase)?;
            let identity = NodeIdentity::from_mnemonic_phrase(phrase.trim())
                .map_err(|_| anyhow::anyhow!("That is not a valid recovery phrase."))?;
            identity_storage::save_identity(&identity)?;
            println!("Identity imported: {}", identity.short_id());
            Ok(())
        }
        _ => {
            eprintln!("Usage: apn_node identity <show-phrase|import [--force]>");
            std::process::exit(2);
        }
    }
}

fn print_help() {
    println!("APN Node - Alpha Protocol Network node\n");
    println!("Usage:");
    println!("  apn_node [run] [OPTIONS]        Run the node (default)");
    println!("  apn_node status                 Node id, relay connection, last heartbeat");
    println!("  apn_node claim-code             Show the claim code for the Dashboard");
    println!("  apn_node identity show-phrase   Show the recovery phrase");
    println!("  apn_node identity import        Replace the identity (phrase read from stdin)");
    println!("  apn_node link <key|add|remove|list|send|inbox>");
    println!("                                  Encrypted messages between paired nodes\n");
    println!("Options for run:");
    println!("  --relay <URL>                Relay URL (overrides APN_RELAY_URL)");
    println!("  --heartbeat-interval <SECS>  Heartbeat interval in seconds (default: 30)");
    println!("  --name <NAME>                Display name for this node (also APN_NODE_NAME)");
    println!("  --capabilities <LIST>        relay,compute,storage (default: all three)");
    println!("  --share-hardware             Also send hostname and hardware details");
    println!("                               (off by default; also APN_SHARE_HARDWARE=1)");
    println!("  --no-heartbeat               Announce once, send no heartbeats");
    println!("  --control <ADDR>             Local control API, e.g. 127.0.0.1:7345");
    println!("                               (also APN_CONTROL_ADDR; token: apn_node control-token)");
    println!("  -V, --version                Show the version");
    println!("  -h, --help                   Show this help\n");
    println!("Environment:");
    println!("  APN_RELAY_URL       nats://host:4222 or tls://host:4222 (TLS)");
    println!(
        "                      default: {}",
        alpha_protocol_core::DEFAULT_NATS_RELAY
    );
    println!("  APN_RELAY_USER      relay user name   (with APN_RELAY_PASSWORD)");
    println!("  APN_RELAY_PASSWORD  relay password");
    println!("  APN_RELAY_CREDS     path to a NATS .creds file (instead of user/password)");
    println!("  APN_RELAY_CA        optional PEM file with the relay's CA certificate");
    println!("  APN_DATA_DIR        where the identity is kept (default ~/.apn)");
    println!("  APN_LOG             log filter, e.g. debug\n");
    println!("Identity:");
    println!("  Stored in $APN_DATA_DIR (default ~/.apn), readable only by its owner.");
    println!("  The recovery phrase is shown once, when the identity is created.");
}
