use serde::{Deserialize, Serialize};

fn default_protocol() -> String {
    "wzry".to_string()
}

fn default_alpn() -> String {
    "h3".to_string()
}

fn default_hop_interval() -> u64 {
    10
}

fn default_retry_interval() -> u64 {
    1
}

fn default_udp_idle_timeout() -> u64 {
    60
}

fn default_tcp_timeout() -> u64 {
    300
}

fn default_socket_buffer() -> usize {
    16 * 1024 * 1024
}

fn default_recv_window_conn() -> u32 {
    16 * 1024 * 1024
}

fn default_recv_window() -> u32 {
    64 * 1024 * 1024
}

fn default_true() -> bool {
    true
}

fn default_cwnd_mult() -> f64 {
    1.0
}

fn default_initial_mtu() -> u16 {
    1200
}

fn default_ack_threshold() -> u64 {
    0
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ServerConfig {
    pub listen: String,
    #[serde(default = "default_protocol")]
    pub protocol: String,
    pub cert: String,
    pub key: String,
    #[serde(default)]
    pub auth_str: String,
    #[serde(default)]
    pub up_mbps: u64,
    #[serde(default)]
    pub down_mbps: u64,
    #[serde(default)]
    pub fec: bool,
    #[serde(default = "default_alpn")]
    pub alpn: String,
    #[serde(default = "default_true")]
    pub disable_mtu_discovery: bool,
    #[serde(default = "default_initial_mtu")]
    pub initial_mtu: u16,
    #[serde(default = "default_cwnd_mult")]
    pub cwnd_mult: f64,
    #[serde(default = "default_ack_threshold")]
    pub ack_threshold: u64,
    #[serde(default = "default_udp_idle_timeout")]
    pub udp_idle_timeout: u64,
    #[serde(default = "default_socket_buffer")]
    pub socket_buffer: usize,
    #[serde(default = "default_recv_window_conn")]
    pub recv_window_conn: u32,
    #[serde(default = "default_recv_window")]
    pub recv_window: u32,
    #[serde(default)]
    pub multi_thread: bool,
}

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct ListenOpt {
    #[serde(default)]
    pub listen: String,
    #[serde(default = "default_tcp_timeout")]
    pub timeout: u64,
}

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct RelayTcpOpt {
    #[serde(default)]
    pub listen: String,
    #[serde(default)]
    pub remote: String,
    #[serde(default = "default_tcp_timeout")]
    pub timeout: u64,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ClientConfig {
    pub server: String,
    #[serde(default = "default_protocol")]
    pub protocol: String,
    #[serde(default)]
    pub auth_str: String,
    #[serde(default)]
    pub up_mbps: u64,
    #[serde(default)]
    pub down_mbps: u64,
    #[serde(default)]
    pub fec: bool,
    #[serde(default = "default_hop_interval")]
    pub hop_interval: u64,
    #[serde(default)]
    pub retry: i32,
    #[serde(default = "default_retry_interval")]
    pub retry_interval: u64,
    #[serde(default)]
    pub socks5: Option<ListenOpt>,
    #[serde(default)]
    pub redirect_tcp: Option<ListenOpt>,
    #[serde(default)]
    pub tproxy_udp: Option<ListenOpt>,
    #[serde(default)]
    pub relay_tcps: Vec<RelayTcpOpt>,
    #[serde(default)]
    pub insecure: bool,
    #[serde(default)]
    pub ca: String,
    #[serde(default = "default_alpn")]
    pub alpn: String,
    #[serde(default)]
    pub server_name: String,
    #[serde(default = "default_true")]
    pub disable_mtu_discovery: bool,
    #[serde(default = "default_initial_mtu")]
    pub initial_mtu: u16,
    #[serde(default = "default_cwnd_mult")]
    pub cwnd_mult: f64,
    #[serde(default = "default_ack_threshold")]
    pub ack_threshold: u64,
    #[serde(default = "default_socket_buffer")]
    pub socket_buffer: usize,
    #[serde(default = "default_recv_window_conn")]
    pub recv_window_conn: u32,
    #[serde(default = "default_recv_window")]
    pub recv_window: u32,
    #[serde(default)]
    pub multi_thread: bool,
}

pub fn load_server_config(path: &str) -> anyhow::Result<ServerConfig> {
    let data = std::fs::read_to_string(path)?;
    let cfg: ServerConfig = serde_json::from_str(&data)?;
    Ok(cfg)
}

pub fn load_client_config(path: &str) -> anyhow::Result<ClientConfig> {
    let data = std::fs::read_to_string(path)?;
    let cfg: ClientConfig = serde_json::from_str(&data)?;
    Ok(cfg)
}
