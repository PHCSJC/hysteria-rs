mod brutal;
mod client;
mod config;
mod fec;
mod protocol;
mod server;
mod socks5;
mod tproxy;
mod wzry_udp;

use anyhow::Result;
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "hysteria-rs", version, about = "High-performance Rust QUIC proxy")]
struct Cli {
    #[command(subcommand)]
    cmd: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run in server mode
    Server {
        #[arg(short, long)]
        config: String,
    },
    /// Run in client mode
    Client {
        #[arg(short, long)]
        config: String,
    },
}

fn main() -> Result<()> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    match cli.cmd {
        Command::Server { config } => {
            let cfg = config::load_server_config(&config)?;
            let rt = if cfg.multi_thread {
                tokio::runtime::Builder::new_multi_thread()
                    .enable_all()
                    .build()?
            } else {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()?
            };
            rt.block_on(server::run_server(cfg))
        }
        Command::Client { config } => {
            let cfg = config::load_client_config(&config)?;
            let rt = if cfg.multi_thread {
                tokio::runtime::Builder::new_multi_thread()
                    .enable_all()
                    .build()?
            } else {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()?
            };
            rt.block_on(async move {
                let c = client::HyClient::new(cfg.clone()).await?;
                let mut tasks = Vec::new();
                if let Some(ref opt) = cfg.socks5 {
                    if !opt.listen.is_empty() {
                        let cc = c.clone();
                        let l = opt.listen.clone();
                        tasks.push(tokio::spawn(async move { socks5::run_socks5(cc, l).await }));
                    }
                }
                if let Some(ref opt) = cfg.redirect_tcp {
                    if !opt.listen.is_empty() {
                        let cc = c.clone();
                        let l = opt.listen.clone();
                        tasks.push(tokio::spawn(async move {
                            tproxy::run_redirect_tcp(cc, l).await
                        }));
                    }
                }
                if let Some(ref opt) = cfg.tproxy_udp {
                    if !opt.listen.is_empty() {
                        let cc = c.clone();
                        let l = opt.listen.clone();
                        let t = opt.timeout;
                        tasks.push(tokio::spawn(async move {
                            tproxy::run_tproxy_udp(cc, l, t).await
                        }));
                    }
                }
                for opt in &cfg.relay_tcps {
                    if !opt.listen.is_empty() && !opt.remote.is_empty() {
                        let cc = c.clone();
                        let l = opt.listen.clone();
                        let r = opt.remote.clone();
                        let t = opt.timeout;
                        tasks.push(tokio::spawn(async move {
                            tproxy::run_relay_tcp(cc, l, r, t).await
                        }));
                    }
                }
                if tasks.is_empty() {
                    anyhow::bail!(
                        "no inbound mode enabled (socks5 / redirect_tcp / tproxy_udp / relay_tcps)"
                    );
                }
                let _ = tokio::signal::ctrl_c().await;
                Ok::<(), anyhow::Error>(())
            })
        }
    }
}
