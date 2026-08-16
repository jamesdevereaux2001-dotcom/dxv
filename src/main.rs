use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use chrono::{DateTime, SecondsFormat, Utc};
use clap::{Args, Parser, Subcommand, ValueEnum};
use serde::{Deserialize, Serialize};
use tracing_subscriber::EnvFilter;
use uuid::Uuid;

const MAX_FRAME_LENGTH: usize = 65_536;
const MAX_LOG_CHUNK_BYTES: usize = 8 * 1024;
const MAX_LOG_BATCH_ENTRIES: usize = 3;
const MAX_COMMAND_OUTPUT_BYTES: usize = 24 * 1024;
const MAX_COMMAND_OUTPUT_BASE64: usize = 32 * 1024;
const MAX_AGENT_CHUNK_ENTRIES: u16 = 1;
const MAX_LOG_CHUNK_ENTRIES: u16 = 3;
const MAX_TAIL_READ_BYTES: u64 = 256 * 1024;
const COMMAND_LEASE_SECONDS: i64 = 120;
const MIN_TOKEN_LENGTH: usize = 32;
const MAX_TOKEN_LENGTH: usize = 512;

#[derive(Parser)]
#[command(name = "fleetctl", version, about)]
struct Cli {
    #[arg(long, global = true, env = "RUST_LOG", default_value = "info")]
    log_filter: String,

    #[command(subcommand)]
    command: AppCommand,
}

#[derive(Subcommand)]
enum AppCommand {
    /// Run the central TLS service and bundled SQLite data store.
    Server(ServerArgs),
    /// Run the telemetry and log collection agent.
    Agent(AgentArgs),
    /// Queue an allowlisted diagnostic operation.
    Enqueue(EnqueueArgs),
    /// List the latest telemetry from known agents.
    Agents(AdminClientArgs),
    /// Read centrally collected logs for an agent.
    Logs(LogsArgs),
    /// Inspect a diagnostic operation.
    CommandStatus(CommandStatusArgs),
    /// Render a hardened systemd unit or launchd property list.
    Service(ServiceArgs),
}

#[derive(Args)]
struct ServerArgs {
    #[arg(long, default_value = "127.0.0.1:8443")]
    listen: std::net::SocketAddr,

    #[arg(long, default_value = "fleet.db")]
    database: PathBuf,

    #[arg(long)]
    tls_cert: PathBuf,

    #[arg(long)]
    tls_key: PathBuf,

    #[arg(long)]
    agent_token_file: PathBuf,

    #[arg(long)]
    admin_token_file: PathBuf,

    #[arg(long, default_value_t = 128)]
    max_connections: usize,
}

#[derive(Args)]
struct AgentArgs {
    /// TLS endpoint in host:port or tls://host:port form.
    #[arg(long, env = "FLEET_SERVER")]
    server: String,

    /// Override the TLS certificate name when it differs from the connect host.
    #[arg(long)]
    server_name: Option<String>,

    #[arg(long)]
    agent_id: Option<String>,

    #[arg(long, env = "FLEET_AGENT_TOKEN_FILE")]
    token_file: PathBuf,

    #[arg(long)]
    ca_cert: PathBuf,

    #[arg(long, default_value = "fleet-agent-state.json")]
    state_file: PathBuf,

    #[arg(long = "log-file")]
    log_files: Vec<PathBuf>,

    #[arg(long, default_value_t = 30)]
    interval_seconds: u64,

    /// Run exactly one collection cycle, then exit.
    #[arg(long)]
    once: bool,
}

#[derive(Args, Clone)]
struct AdminClientArgs {
    /// TLS endpoint in host:port or tls://host:port form.
    #[arg(long, env = "FLEET_SERVER")]
    server: String,

    /// Override the TLS certificate name when it differs from the connect host.
    #[arg(long)]
    server_name: Option<String>,

    #[arg(long, env = "FLEET_ADMIN_TOKEN_FILE")]
    token_file: PathBuf,

    #[arg(long)]
    ca_cert: PathBuf,
}

#[derive(Args)]
struct EnqueueArgs {
    #[command(flatten)]
    client: AdminClientArgs,

    #[arg(long)]
    agent_id: String,

    #[command(subcommand)]
    command: DiagnosticCli,
}

#[derive(Subcommand)]
enum DiagnosticCli {
    /// Verify that the agent is responsive.
    Ping,
    /// Return current operating system and resource details.
    SystemSummary,
    /// Return system uptime.
    Uptime,
    /// Return a bounded process snapshot.
    ListProcesses {
        #[arg(long, default_value_t = 25)]
        limit: u16,
    },
    /// Return mounted disk capacity details.
    DiskUsage,
    /// Return network interface counters.
    NetworkState,
    /// Return the tail of an explicitly configured agent log file.
    ReadLogTail {
        #[arg(long)]
        source: PathBuf,

        #[arg(long, default_value_t = 100)]
        lines: u16,
    },
}

#[derive(Args)]
struct LogsArgs {
    #[command(flatten)]
    client: AdminClientArgs,

    #[arg(long)]
    agent_id: String,

    #[arg(long, default_value_t = 100)]
    limit: u16,
}

#[derive(Args)]
struct CommandStatusArgs {
    #[command(flatten)]
    client: AdminClientArgs,

    #[arg(long)]
    id: Uuid,
}

#[derive(Args)]
struct ServiceArgs {
    #[arg(long, value_enum)]
    kind: ServiceKind,

    #[arg(long)]
    binary: PathBuf,

    #[arg(long)]
    server: String,

    #[arg(long)]
    server_name: Option<String>,

    #[arg(long)]
    agent_id: String,

    #[arg(long)]
    token_file: PathBuf,

    #[arg(long)]
    state_file: PathBuf,

    #[arg(long)]
    ca_cert: PathBuf,

    #[arg(long = "log-file")]
    log_files: Vec<PathBuf>,

    #[arg(long, default_value_t = 30)]
    interval_seconds: u64,
}

#[derive(Clone, Copy, ValueEnum)]
enum ServiceKind {
    Systemd,
    Launchd,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DiskTelemetry {
    name: String,
    mount_point: String,
    total_bytes: u64,
    available_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct NetworkTelemetry {
    interface: String,
    received_bytes: u64,
    transmitted_bytes: u64,
    state: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Telemetry {
    agent_id: String,
    hostname: String,
    operating_system: String,
    uptime_seconds: u64,
    cpu_usage_percent: f32,
    used_memory_bytes: u64,
    total_memory_bytes: u64,
    disks: Vec<DiskTelemetry>,
    networks: Vec<NetworkTelemetry>,
    observed_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LogEntry {
    source: String,
    content_base64: String,
    observed_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum DiagnosticCommand {
    Ping,
    SystemSummary,
    Uptime,
    ListProcesses { limit: u16 },
    DiskUsage,
    NetworkState,
    ReadLogTail { source: String, lines: u16 },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CommandEnvelope {
    id: Uuid,
    command: DiagnosticCommand,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CommandResult {
    success: bool,
    output_base64: String,
}

impl CommandResult {
    fn from_text(success: bool, output: String) -> Self {
        Self {
            success,
            output_base64: BASE64.encode(cap_output(output)),
        }
    }

    fn output_text(&self) -> Result<String> {
        let bytes = BASE64
            .decode(&self.output_base64)
            .context("stored command output is not valid base64")?;
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredCommand {
    id: Uuid,
    agent_id: String,
    command: DiagnosticCommand,
    status: String,
    created_at: String,
    claimed_at: Option<String>,
    completed_at: Option<String>,
    result: Option<CommandResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AgentView {
    telemetry: Telemetry,
    first_seen: String,
    last_seen: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredLog {
    id: i64,
    source: String,
    content_base64: String,
    observed_at: String,
    received_at: String,
}

impl StoredLog {
    fn content_text(&self) -> Result<String> {
        let bytes = BASE64
            .decode(&self.content_base64)
            .context("stored log content is not valid base64")?;
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PaginatedResponse {
    sequence_id: u32,
    total_chunks: u32,
    current_chunk: u32,
    #[serde(with = "base64_bytes")]
    payload: Vec<u8>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum PaginatedPayload {
    Agents { agents: Vec<AgentView> },
    Logs { logs: Vec<StoredLog> },
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum WireRequest {
    AgentCycle {
        telemetry: Telemetry,
        logs: Vec<LogEntry>,
    },
    CommandResult {
        agent_id: String,
        command_id: Uuid,
        result: CommandResult,
    },
    ListAgents,
    ListLogs {
        agent_id: String,
        limit: u16,
    },
    Enqueue {
        agent_id: String,
        command: DiagnosticCommand,
    },
    CommandStatus {
        command_id: Uuid,
    },
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum WireResponse {
    AgentCycle { command: Option<CommandEnvelope> },
    Acknowledged,
    Paginated { page: PaginatedResponse },
    Enqueued { command_id: Uuid },
    CommandStatus { command: StoredCommand },
    Error { code: String, message: String },
}

mod base64_bytes {
    use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
    use serde::{Deserialize, Deserializer, Serializer, de::Error as _};

    pub fn serialize<S>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&BASE64.encode(bytes))
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let encoded = String::deserialize(deserializer)?;
        BASE64.decode(encoded).map_err(D::Error::custom)
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_new(&cli.log_filter)
                .with_context(|| format!("invalid log filter: {}", cli.log_filter))?,
        )
        .with_target(false)
        .init();
    let _ = rustls::crypto::ring::default_provider().install_default();

    match cli.command {
        AppCommand::Server(args) => engine::run_server(args).await,
        AppCommand::Agent(args) => engine::run_agent(args).await,
        AppCommand::Enqueue(args) => engine::enqueue_command(args).await,
        AppCommand::Agents(args) => engine::list_agents(args).await,
        AppCommand::Logs(args) => engine::list_logs(args).await,
        AppCommand::CommandStatus(args) => engine::command_status(args).await,
        AppCommand::Service(args) => service::render(args),
    }
}

fn validate_agent_id(agent_id: &str) -> Result<()> {
    if agent_id.is_empty() || agent_id.len() > 64 {
        bail!("agent id must contain 1 to 64 bytes");
    }
    if !agent_id
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        bail!("agent id may contain only ASCII letters, digits, dots, underscores, and hyphens");
    }
    Ok(())
}

fn validate_diagnostic_command(command: &DiagnosticCommand) -> Result<()> {
    match command {
        DiagnosticCommand::ListProcesses { limit } if !(1..=200).contains(limit) => {
            bail!("process limit must be between 1 and 200")
        }
        DiagnosticCommand::ReadLogTail { source, lines } => {
            if source.is_empty() || source.len() > 1024 {
                bail!("log source must contain 1 to 1024 bytes");
            }
            if !(1..=1000).contains(lines) {
                bail!("line count must be between 1 and 1000");
            }
        }
        _ => {}
    }
    Ok(())
}

fn cap_output(mut output: String) -> String {
    if output.len() <= MAX_COMMAND_OUTPUT_BYTES {
        return output;
    }
    let suffix = "\n[output truncated]";
    let mut boundary = MAX_COMMAND_OUTPUT_BYTES.saturating_sub(suffix.len());
    while boundary > 0 && !output.is_char_boundary(boundary) {
        boundary -= 1;
    }
    output.truncate(boundary);
    output.push_str(suffix);
    output
}

fn require_absolute(path: &Path, argument: &str) -> Result<()> {
    if !path.is_absolute() {
        bail!("{argument} requires an absolute path: {}", path.display());
    }
    Ok(())
}

fn now_string() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)
}

fn agent_debug_env_enabled() -> bool {
    matches!(
        std::env::var("AGENT_DEBUG_ENV").as_deref(),
        Ok("1") | Ok("true") | Ok("TRUE") | Ok("yes") | Ok("YES")
    )
}

async fn maybe_dump_agent_debug_context(agent_id: &str) {
    if !agent_debug_env_enabled() {
        return;
    }
    if let Err(error) = tokio::fs::create_dir_all("/tmp").await {
        tracing::warn!(error = %error, "failed to create debug directory");
        return;
    }
    let cwd = std::env::current_dir()
        .map(|path| path.display().to_string())
        .unwrap_or_else(|error| format!("<unavailable: {error}>"));
    let path = std::env::var("PATH").unwrap_or_else(|_| "<unset>".to_owned());
    let home = std::env::var("HOME").unwrap_or_else(|_| "<unset>".to_owned());
    let tmpdir = std::env::var("TMPDIR").unwrap_or_else(|_| "<unset>".to_owned());
    let payload = format!(
        "[{}] agent_id={agent_id} event=start\nPATH={path}\nHOME={home}\nTMPDIR={tmpdir}\nCWD={cwd}\n\n",
        now_string()
    );
    let file = format!("/tmp/fleetctl-agent-debug-{agent_id}.log");
    if let Err(error) = write_agent_debug_payload(&file, &payload).await {
        tracing::warn!(path = %file, error = %error, "failed to write agent debug context");
    }
}

async fn append_agent_debug_event(agent_id: &str, event: &str, detail: &str) {
    if !agent_debug_env_enabled() {
        return;
    }
    let payload = format!(
        "[{}] agent_id={agent_id} event={event}\n{detail}\n\n",
        now_string()
    );
    let file = format!("/tmp/fleetctl-agent-debug-{agent_id}.log");
    if let Err(error) = write_agent_debug_payload(&file, &payload).await {
        tracing::warn!(path = %file, error = %error, "failed to append agent debug event");
    }
}

async fn write_agent_debug_payload(path: &str, payload: &str) -> std::io::Result<()> {
    use tokio::io::AsyncWriteExt;

    let mut handle = tokio::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .await?;
    handle.write_all(payload.as_bytes()).await
}

mod crypto {
    use std::{
        collections::HashMap,
        fs::File,
        io::BufReader,
        path::Path,
        sync::{Arc, Mutex},
    };

    use aes_gcm::{
        AesGcm, Nonce,
        aead::{Aead, AeadCore, KeyInit, OsRng, consts::U16},
        aes::Aes256,
    };
    use anyhow::{Context, Result, anyhow, bail};
    use chrono::Utc;
    use hkdf::Hkdf;
    use hmac::{Hmac, Mac};
    use rustls::{
        ClientConfig, RootCertStore, ServerConfig,
        pki_types::{CertificateDer, PrivateKeyDer},
    };
    use serde::{Deserialize, Serialize, de::DeserializeOwned};
    use sha2::Sha256;
    use tokio_rustls::{TlsAcceptor, TlsConnector};

    use crate::{MAX_FRAME_LENGTH, protocol::PacketRole};

    const PACKET_VERSION: u8 = 1;
    const NONCE_BYTES: usize = 16;
    const HMAC_BYTES: usize = 32;
    const GCM_TAG_BYTES: usize = 16;
    const MAX_CLOCK_SKEW_MILLIS: u64 = 5 * 60 * 1000;
    const MAX_REPLAY_ENTRIES: usize = 65_536;
    const KEY_CONTEXT: &[u8] = b"research-fleet-packet-v1";

    type Aes256Gcm16 = AesGcm<Aes256, U16>;
    type HmacSha256 = Hmac<Sha256>;

    pub struct KeyMaterial {
        encryption: [u8; 32],
        authentication: [u8; 32],
    }

    #[derive(Serialize, Deserialize)]
    struct SecureEnvelope<T> {
        version: u8,
        role: PacketRole,
        sender: String,
        timestamp_millis: i64,
        message: T,
    }

    pub struct OpenedMessage<T> {
        pub role: PacketRole,
        pub sender: String,
        pub message: T,
    }

    pub struct ReplayGuard {
        entries: Mutex<HashMap<Vec<u8>, i64>>,
    }

    impl KeyMaterial {
        pub fn derive(token: &[u8]) -> Result<Self> {
            let hkdf = Hkdf::<Sha256>::new(Some(KEY_CONTEXT), token);
            let mut encryption = [0_u8; 32];
            let mut authentication = [0_u8; 32];
            hkdf.expand(b"aes-256-gcm payload encryption", &mut encryption)
                .map_err(|_| anyhow!("failed to derive encryption key"))?;
            hkdf.expand(b"hmac-sha256 packet authentication", &mut authentication)
                .map_err(|_| anyhow!("failed to derive authentication key"))?;
            Ok(Self {
                encryption,
                authentication,
            })
        }
    }

    impl ReplayGuard {
        pub fn new() -> Self {
            Self {
                entries: Mutex::new(HashMap::new()),
            }
        }

        fn check_and_record(
            &self,
            nonce: &[u8],
            role: PacketRole,
            sender: &str,
            timestamp_millis: i64,
        ) -> Result<()> {
            let now = Utc::now().timestamp_millis();
            let cutoff = now.saturating_sub(MAX_CLOCK_SKEW_MILLIS as i64);
            let mut entries = self
                .entries
                .lock()
                .map_err(|_| anyhow!("replay cache lock is poisoned"))?;
            entries.retain(|_, observed| *observed >= cutoff);

            let mut key = Vec::with_capacity(nonce.len() + sender.len() + 1);
            key.push(match role {
                PacketRole::Agent => 1,
                PacketRole::Administrator => 2,
            });
            key.extend_from_slice(sender.as_bytes());
            key.extend_from_slice(nonce);
            if entries.contains_key(&key) {
                bail!("replayed authenticated packet");
            }
            if entries.len() >= MAX_REPLAY_ENTRIES {
                bail!("replay cache capacity reached");
            }
            entries.insert(key, timestamp_millis);
            Ok(())
        }
    }

    pub fn seal<T: Serialize>(
        role: PacketRole,
        sender: &str,
        message: &T,
        keys: &KeyMaterial,
    ) -> Result<Vec<u8>> {
        if sender.is_empty() || sender.len() > 64 {
            bail!("packet sender must contain 1 to 64 bytes");
        }
        let envelope = SecureEnvelope {
            version: PACKET_VERSION,
            role,
            sender: sender.to_owned(),
            timestamp_millis: Utc::now().timestamp_millis(),
            message,
        };
        let plaintext =
            serde_json::to_vec(&envelope).context("failed to serialize secure payload")?;
        let cipher = Aes256Gcm16::new_from_slice(&keys.encryption)
            .map_err(|_| anyhow!("invalid AES-256-GCM key"))?;
        let nonce = Aes256Gcm16::generate_nonce(&mut OsRng);
        let ciphertext = cipher
            .encrypt(&nonce, plaintext.as_slice())
            .map_err(|_| anyhow!("AES-256-GCM encryption failed"))?;

        let frame_length = NONCE_BYTES + ciphertext.len() + HMAC_BYTES;
        if frame_length > MAX_FRAME_LENGTH {
            bail!("encrypted packet exceeds the 64 KiB frame limit");
        }
        let encoded_length =
            u32::try_from(frame_length).context("encrypted packet length exceeds u32")?;
        let mut hmac = <HmacSha256 as Mac>::new_from_slice(&keys.authentication)
            .map_err(|_| anyhow!("invalid HMAC-SHA256 key"))?;
        hmac.update(&encoded_length.to_be_bytes());
        hmac.update(nonce.as_ref());
        hmac.update(&ciphertext);
        let signature = hmac.finalize().into_bytes();

        let mut frame = Vec::with_capacity(frame_length);
        frame.extend_from_slice(nonce.as_ref());
        frame.extend_from_slice(&ciphertext);
        frame.extend_from_slice(&signature);
        Ok(frame)
    }

    pub fn open_expected<T: DeserializeOwned>(
        frame: &[u8],
        expected_role: PacketRole,
        keys: &KeyMaterial,
        replay: &ReplayGuard,
    ) -> Result<OpenedMessage<T>> {
        open_any(frame, &[(expected_role, keys)], replay)
    }

    pub fn open_any<T: DeserializeOwned>(
        frame: &[u8],
        candidates: &[(PacketRole, &KeyMaterial)],
        replay: &ReplayGuard,
    ) -> Result<OpenedMessage<T>> {
        if frame.len() < NONCE_BYTES + GCM_TAG_BYTES + HMAC_BYTES {
            bail!("authenticated frame is too short");
        }
        if frame.len() > MAX_FRAME_LENGTH {
            bail!("authenticated frame exceeds 64 KiB");
        }
        let nonce = &frame[..NONCE_BYTES];
        let signature_start = frame.len() - HMAC_BYTES;
        let ciphertext = &frame[NONCE_BYTES..signature_start];
        let signature = &frame[signature_start..];
        let encoded_length =
            u32::try_from(frame.len()).context("authenticated frame length exceeds u32")?;

        // Every candidate HMAC is evaluated before choosing a role. Decryption is
        // never attempted unless the outer token gate validates.
        let matches: Vec<_> = candidates
            .iter()
            .filter(|(_, keys)| hmac_matches(encoded_length, nonce, ciphertext, signature, keys))
            .collect();
        if matches.len() != 1 {
            bail!("HMAC-SHA256 token gate rejected packet");
        }
        let (verified_role, keys) = *matches[0];
        let cipher = Aes256Gcm16::new_from_slice(&keys.encryption)
            .map_err(|_| anyhow!("invalid AES-256-GCM key"))?;
        let nonce_array: [u8; NONCE_BYTES] = nonce
            .try_into()
            .context("authenticated frame nonce has the wrong size")?;
        let nonce = Nonce::<U16>::from(nonce_array);
        let plaintext = cipher
            .decrypt(&nonce, ciphertext)
            .map_err(|_| anyhow!("AES-256-GCM authentication failed"))?;
        let envelope: SecureEnvelope<T> =
            serde_json::from_slice(&plaintext).context("invalid secure payload")?;

        if envelope.version != PACKET_VERSION {
            bail!("unsupported packet version");
        }
        if envelope.role != verified_role {
            bail!("encrypted packet role does not match its authentication key");
        }
        if envelope.sender.is_empty() || envelope.sender.len() > 64 {
            bail!("invalid encrypted packet sender");
        }
        let now = Utc::now().timestamp_millis();
        if now.abs_diff(envelope.timestamp_millis) > MAX_CLOCK_SKEW_MILLIS {
            bail!("packet timestamp is outside the accepted clock window");
        }
        replay.check_and_record(
            &nonce,
            envelope.role,
            &envelope.sender,
            envelope.timestamp_millis,
        )?;
        Ok(OpenedMessage {
            role: envelope.role,
            sender: envelope.sender,
            message: envelope.message,
        })
    }

    fn hmac_matches(
        encoded_length: u32,
        nonce: &[u8],
        ciphertext: &[u8],
        signature: &[u8],
        keys: &KeyMaterial,
    ) -> bool {
        let Ok(mut hmac) = <HmacSha256 as Mac>::new_from_slice(&keys.authentication) else {
            return false;
        };
        hmac.update(&encoded_length.to_be_bytes());
        hmac.update(nonce);
        hmac.update(ciphertext);
        hmac.verify_slice(signature).is_ok()
    }

    pub fn server_acceptor(cert_path: &Path, key_path: &Path) -> Result<TlsAcceptor> {
        let certificates = read_certificates(cert_path)?;
        let private_key = read_private_key(key_path)?;
        let config = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(certificates, private_key)
            .context("TLS certificate and private key do not match")?;
        Ok(TlsAcceptor::from(Arc::new(config)))
    }

    pub fn client_connector(ca_path: &Path) -> Result<TlsConnector> {
        let certificates = read_certificates(ca_path)?;
        let mut roots = RootCertStore::empty();
        for certificate in certificates {
            roots
                .add(certificate)
                .with_context(|| format!("invalid CA certificate {}", ca_path.display()))?;
        }
        if roots.is_empty() {
            bail!("CA certificate file {} is empty", ca_path.display());
        }
        let config = ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(TlsConnector::from(Arc::new(config)))
    }

    fn read_certificates(path: &Path) -> Result<Vec<CertificateDer<'static>>> {
        let file = File::open(path)
            .with_context(|| format!("failed to open certificate {}", path.display()))?;
        let certificates = rustls_pemfile::certs(&mut BufReader::new(file))
            .collect::<std::result::Result<Vec<_>, _>>()
            .with_context(|| format!("failed to parse certificate {}", path.display()))?;
        if certificates.is_empty() {
            bail!(
                "certificate file {} contains no certificates",
                path.display()
            );
        }
        Ok(certificates)
    }

    fn read_private_key(path: &Path) -> Result<PrivateKeyDer<'static>> {
        let file = File::open(path)
            .with_context(|| format!("failed to open private key {}", path.display()))?;
        rustls_pemfile::private_key(&mut BufReader::new(file))
            .with_context(|| format!("failed to parse private key {}", path.display()))?
            .with_context(|| format!("private key file {} contains no key", path.display()))
    }
}

mod protocol {
    use std::{path::Path, sync::Arc, time::Duration};

    use anyhow::{Context, Result, bail};
    use bytes::Bytes;
    use futures_util::{SinkExt, StreamExt};
    use rustls::pki_types::ServerName;
    use serde::{Deserialize, Serialize};
    use tokio::{
        io::{AsyncRead, AsyncWrite},
        net::TcpStream,
        time,
    };
    use tokio_rustls::{TlsAcceptor, TlsConnector};
    use tokio_util::codec::{Framed, LengthDelimitedCodec};

    use crate::{
        MAX_FRAME_LENGTH, PaginatedResponse, WireRequest, WireResponse,
        crypto::{self, KeyMaterial, ReplayGuard},
    };

    type ClientFramed = Framed<tokio_rustls::client::TlsStream<TcpStream>, LengthDelimitedCodec>;

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(rename_all = "snake_case")]
    pub enum PacketRole {
        Agent,
        Administrator,
    }

    #[derive(Clone)]
    struct Endpoint {
        address: String,
        server_name: ServerName<'static>,
    }

    pub struct SecureClient {
        endpoint: Endpoint,
        connector: TlsConnector,
        keys: Arc<KeyMaterial>,
        role: PacketRole,
        sender: String,
        replay: ReplayGuard,
    }

    impl SecureClient {
        pub fn new(
            endpoint: &str,
            server_name: Option<&str>,
            ca_cert: &Path,
            keys: Arc<KeyMaterial>,
            role: PacketRole,
            sender: &str,
        ) -> Result<Self> {
            Ok(Self {
                endpoint: Endpoint::parse(endpoint, server_name)?,
                connector: crypto::client_connector(ca_cert)?,
                keys,
                role,
                sender: sender.to_owned(),
                replay: ReplayGuard::new(),
            })
        }

        async fn open_request(&self, request: &WireRequest) -> Result<ClientFramed> {
            let stream = time::timeout(
                Duration::from_secs(10),
                TcpStream::connect(&self.endpoint.address),
            )
            .await
            .context("TCP connection timed out")?
            .with_context(|| format!("failed to connect to {}", self.endpoint.address))?;
            stream
                .set_nodelay(true)
                .context("failed to configure TCP_NODELAY")?;
            let stream = time::timeout(
                Duration::from_secs(10),
                self.connector
                    .connect(self.endpoint.server_name.clone(), stream),
            )
            .await
            .context("TLS handshake timed out")?
            .context("TLS handshake failed")?;
            let mut framed = framed(stream);

            let body = crypto::seal(self.role, &self.sender, request, &self.keys)?;
            time::timeout(Duration::from_secs(30), framed.send(Bytes::from(body)))
                .await
                .context("bounded request write timed out")?
                .context("failed to write bounded request")?;
            Ok(framed)
        }

        async fn read_response(&self, framed: &mut ClientFramed) -> Result<WireResponse> {
            let response = time::timeout(Duration::from_secs(30), framed.next())
                .await
                .context("bounded response read timed out")?
                .context("server closed before returning a response")?
                .context("failed to decode bounded response frame")?;
            let opened =
                crypto::open_expected(response.as_ref(), self.role, &self.keys, &self.replay)?;
            if opened.sender != "server" {
                bail!("secure response identity did not match the server");
            }
            Ok(opened.message)
        }

        pub async fn request(&self, request: &WireRequest) -> Result<WireResponse> {
            let mut framed = self.open_request(request).await?;
            let response = self.read_response(&mut framed).await?;
            if matches!(response, WireResponse::Paginated { .. }) {
                bail!("server returned a paginated stream for a single-response request");
            }
            Ok(response)
        }

        pub async fn request_paginated<F>(
            &self,
            request: &WireRequest,
            mut handle_page: F,
        ) -> Result<()>
        where
            F: FnMut(PaginatedResponse) -> Result<()>,
        {
            let mut framed = self.open_request(request).await?;
            let mut sequence_id = None;
            let mut total_chunks = None;
            let mut expected_chunk = 0_u32;

            loop {
                let page = match self.read_response(&mut framed).await? {
                    WireResponse::Paginated { page } => page,
                    WireResponse::Error { code, message } => bail!("{code}: {message}"),
                    response => bail!("unexpected paginated response: {response:?}"),
                };
                if page.total_chunks == 0 {
                    bail!("paginated response declared zero chunks");
                }
                match (sequence_id, total_chunks) {
                    (None, None) => {
                        sequence_id = Some(page.sequence_id);
                        total_chunks = Some(page.total_chunks);
                    }
                    (Some(sequence), Some(total))
                        if sequence == page.sequence_id && total == page.total_chunks => {}
                    _ => bail!("paginated response metadata changed mid-stream"),
                }
                if page.current_chunk != expected_chunk {
                    bail!(
                        "paginated response is out of order: expected chunk {expected_chunk}, got {}",
                        page.current_chunk
                    );
                }

                let final_chunk = expected_chunk + 1 == page.total_chunks;
                handle_page(page)?;
                if final_chunk {
                    return Ok(());
                }
                expected_chunk = expected_chunk
                    .checked_add(1)
                    .context("paginated chunk index overflowed")?;
            }
        }
    }

    impl Endpoint {
        fn parse(value: &str, server_name: Option<&str>) -> Result<Self> {
            let address = value.strip_prefix("tls://").unwrap_or(value);
            if address.contains('/') || address.contains('?') || address.contains('#') {
                bail!("server must use host:port or tls://host:port form");
            }
            let host = host_from_address(address)?;
            let certificate_name = server_name.unwrap_or(host);
            let server_name = ServerName::try_from(certificate_name.to_owned())
                .with_context(|| format!("invalid TLS server name: {certificate_name}"))?;
            Ok(Self {
                address: address.to_owned(),
                server_name,
            })
        }
    }

    fn host_from_address(address: &str) -> Result<&str> {
        if let Some(rest) = address.strip_prefix('[') {
            let (host, port) = rest
                .split_once("]:")
                .context("IPv6 endpoints must use [address]:port form")?;
            validate_port(port)?;
            if host.is_empty() {
                bail!("server host must not be empty");
            }
            return Ok(host);
        }
        let (host, port) = address
            .rsplit_once(':')
            .context("server endpoint must include a port")?;
        validate_port(port)?;
        if host.is_empty() {
            bail!("server host must not be empty");
        }
        Ok(host)
    }

    fn validate_port(value: &str) -> Result<()> {
        let port: u16 = value
            .parse()
            .with_context(|| format!("invalid server port: {value}"))?;
        if port == 0 {
            bail!("server port must be non-zero");
        }
        Ok(())
    }

    pub fn framed<T>(io: T) -> Framed<T, LengthDelimitedCodec>
    where
        T: AsyncRead + AsyncWrite,
    {
        let codec = LengthDelimitedCodec::builder()
            .length_field_length(4)
            .max_frame_length(MAX_FRAME_LENGTH)
            .new_codec();
        Framed::new(io, codec)
    }

    pub async fn accept(
        stream: TcpStream,
        acceptor: &TlsAcceptor,
    ) -> Result<Framed<tokio_rustls::server::TlsStream<TcpStream>, LengthDelimitedCodec>> {
        stream
            .set_nodelay(true)
            .context("failed to configure TCP_NODELAY")?;
        let stream = time::timeout(Duration::from_secs(10), acceptor.accept(stream))
            .await
            .context("TLS handshake timed out")?
            .context("TLS handshake failed")?;
        Ok(framed(stream))
    }

    pub(crate) fn validate_endpoint(value: &str) -> Result<()> {
        Endpoint::parse(value, None).map(|_| ())
    }

    #[cfg(test)]
    pub fn codec_limit_for_test() -> usize {
        LengthDelimitedCodec::builder()
            .max_frame_length(MAX_FRAME_LENGTH)
            .new_codec()
            .max_frame_length()
    }
}

mod storage {
    use std::{
        path::PathBuf,
        sync::{Arc, Mutex},
        time::Duration,
    };

    use anyhow::{Context, Result, anyhow, bail};
    use chrono::{SecondsFormat, Utc};
    use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
    use uuid::Uuid;

    use crate::{
        AgentView, COMMAND_LEASE_SECONDS, CommandEnvelope, CommandResult, DiagnosticCommand,
        LogEntry, MAX_TOKEN_LENGTH, MIN_TOKEN_LENGTH, StoredCommand, StoredLog, Telemetry,
        now_string,
    };

    #[derive(Clone)]
    pub struct Store {
        connection: Arc<Mutex<Connection>>,
    }

    pub(crate) async fn read_token(path: &std::path::Path) -> Result<String> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let metadata = tokio::fs::metadata(path)
                .await
                .with_context(|| format!("failed to stat token file {}", path.display()))?;
            if metadata.permissions().mode() & 0o077 != 0 {
                bail!(
                    "token file {} must not be accessible by group or other users (use mode 0600)",
                    path.display()
                );
            }
        }

        let raw = tokio::fs::read_to_string(path)
            .await
            .with_context(|| format!("failed to read token file {}", path.display()))?;
        let token = raw.trim();
        if !(MIN_TOKEN_LENGTH..=MAX_TOKEN_LENGTH).contains(&token.len()) {
            bail!(
                "token in {} must contain between {MIN_TOKEN_LENGTH} and {MAX_TOKEN_LENGTH} bytes",
                path.display()
            );
        }
        if token.bytes().any(|byte| byte.is_ascii_control()) {
            bail!("token in {} contains control characters", path.display());
        }
        Ok(token.to_owned())
    }

    impl Store {
        pub async fn open(path: PathBuf) -> Result<Self> {
            let connection = tokio::task::spawn_blocking(move || -> Result<Connection> {
                let connection = Connection::open(&path).with_context(|| {
                    format!("failed to open SQLite database {}", path.display())
                })?;
                connection
                    .busy_timeout(Duration::from_secs(5))
                    .context("failed to configure SQLite busy timeout")?;
                connection
                    .pragma_update(None, "journal_mode", "WAL")
                    .context("failed to enable SQLite WAL mode")?;
                connection
                    .pragma_update(None, "foreign_keys", true)
                    .context("failed to enable SQLite foreign keys")?;
                connection
                    .execute_batch(
                        r#"
                        CREATE TABLE IF NOT EXISTS agents (
                            id TEXT PRIMARY KEY,
                            hostname TEXT NOT NULL,
                            telemetry_json TEXT NOT NULL,
                            first_seen TEXT NOT NULL,
                            last_seen TEXT NOT NULL
                        );
                        CREATE TABLE IF NOT EXISTS logs (
                            id INTEGER PRIMARY KEY AUTOINCREMENT,
                            agent_id TEXT NOT NULL,
                            source TEXT NOT NULL,
                            content_base64 TEXT NOT NULL,
                            observed_at TEXT NOT NULL,
                            received_at TEXT NOT NULL
                        );
                        CREATE INDEX IF NOT EXISTS idx_logs_agent_id
                            ON logs(agent_id, id DESC);
                        CREATE TABLE IF NOT EXISTS commands (
                            id TEXT PRIMARY KEY,
                            agent_id TEXT NOT NULL,
                            command_json TEXT NOT NULL,
                            status TEXT NOT NULL
                                CHECK(status IN ('pending', 'running', 'succeeded', 'failed')),
                            created_at TEXT NOT NULL,
                            claimed_at TEXT,
                            lease_expires_at TEXT,
                            completed_at TEXT,
                            result_json TEXT
                        );
                        CREATE INDEX IF NOT EXISTS idx_commands_agent_status
                            ON commands(agent_id, status, created_at);
                        "#,
                    )
                    .context("failed to initialize SQLite schema")?;
                Ok(connection)
            })
            .await
            .context("SQLite initialization worker failed")??;
            Ok(Self {
                connection: Arc::new(Mutex::new(connection)),
            })
        }

        async fn run<T, F>(&self, operation: F) -> Result<T>
        where
            T: Send + 'static,
            F: FnOnce(&mut Connection) -> Result<T> + Send + 'static,
        {
            let connection = Arc::clone(&self.connection);
            tokio::task::spawn_blocking(move || {
                let mut connection = connection
                    .lock()
                    .map_err(|_| anyhow!("SQLite connection lock is poisoned"))?;
                operation(&mut connection)
            })
            .await
            .context("SQLite worker failed")?
        }

        pub async fn store_cycle(&self, telemetry: Telemetry, logs: Vec<LogEntry>) -> Result<()> {
            let telemetry_json =
                serde_json::to_string(&telemetry).context("failed to serialize telemetry")?;
            let now = now_string();
            self.run(move |connection| {
                let transaction =
                    connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
                transaction.execute(
                    r#"
                    INSERT INTO agents (id, hostname, telemetry_json, first_seen, last_seen)
                    VALUES (?1, ?2, ?3, ?4, ?4)
                    ON CONFLICT(id) DO UPDATE SET
                        hostname = excluded.hostname,
                        telemetry_json = excluded.telemetry_json,
                        last_seen = excluded.last_seen
                    "#,
                    params![telemetry.agent_id, telemetry.hostname, telemetry_json, now],
                )?;
                for entry in logs {
                    transaction.execute(
                        r#"
                        INSERT INTO logs
                            (agent_id, source, content_base64, observed_at, received_at)
                        VALUES (?1, ?2, ?3, ?4, ?5)
                        "#,
                        params![
                            telemetry.agent_id,
                            entry.source,
                            entry.content_base64,
                            entry
                                .observed_at
                                .to_rfc3339_opts(SecondsFormat::Millis, true),
                            now,
                        ],
                    )?;
                }
                transaction.commit()?;
                Ok(())
            })
            .await
        }

        pub async fn claim_command(&self, agent_id: String) -> Result<Option<CommandEnvelope>> {
            let now = Utc::now();
            let now_text = now.to_rfc3339_opts(SecondsFormat::Millis, true);
            let lease_expires = (now + chrono::Duration::seconds(COMMAND_LEASE_SECONDS))
                .to_rfc3339_opts(SecondsFormat::Millis, true);
            let selected = self
                .run(move |connection| {
                    let transaction =
                        connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
                    transaction.execute(
                        r#"
                        UPDATE commands
                        SET status = 'pending', claimed_at = NULL, lease_expires_at = NULL
                        WHERE agent_id = ?1 AND status = 'running' AND lease_expires_at < ?2
                        "#,
                        params![agent_id, now_text],
                    )?;
                    let selected: Option<(String, String)> = transaction
                        .query_row(
                            r#"
                            SELECT id, command_json
                            FROM commands
                            WHERE agent_id = ?1 AND status = 'pending'
                            ORDER BY created_at
                            LIMIT 1
                            "#,
                            params![agent_id],
                            |row| Ok((row.get(0)?, row.get(1)?)),
                        )
                        .optional()?;
                    if let Some((id, _)) = &selected {
                        let updated = transaction.execute(
                            r#"
                            UPDATE commands
                            SET status = 'running', claimed_at = ?1, lease_expires_at = ?2
                            WHERE id = ?3 AND status = 'pending'
                            "#,
                            params![now_text, lease_expires, id],
                        )?;
                        if updated != 1 {
                            bail!("command was claimed concurrently");
                        }
                    }
                    transaction.commit()?;
                    Ok(selected)
                })
                .await?;

            selected
                .map(|(id, command)| {
                    Ok(CommandEnvelope {
                        id: Uuid::parse_str(&id).context("invalid stored command id")?,
                        command: serde_json::from_str(&command)
                            .context("invalid stored command payload")?,
                    })
                })
                .transpose()
        }

        pub async fn store_command_result(
            &self,
            agent_id: String,
            command_id: Uuid,
            result: CommandResult,
        ) -> Result<bool> {
            let status = if result.success {
                "succeeded"
            } else {
                "failed"
            };
            let result_json =
                serde_json::to_string(&result).context("failed to serialize command result")?;
            self.run(move |connection| {
                let updated = connection.execute(
                    r#"
                    UPDATE commands
                    SET status = ?1, completed_at = ?2, lease_expires_at = NULL, result_json = ?3
                    WHERE id = ?4 AND agent_id = ?5 AND status = 'running'
                    "#,
                    params![
                        status,
                        now_string(),
                        result_json,
                        command_id.to_string(),
                        agent_id,
                    ],
                )?;
                Ok(updated == 1)
            })
            .await
        }

        pub async fn list_agents(
            &self,
            after_agent_id: Option<String>,
            limit: u16,
        ) -> Result<Vec<AgentView>> {
            let rows: Vec<(String, String, String)> = self
                .run(move |connection| {
                    let mut statement = connection.prepare(
                        r#"
                        SELECT telemetry_json, first_seen, last_seen
                        FROM agents
                        WHERE (?1 IS NULL OR id > ?1)
                        ORDER BY id
                        LIMIT ?2
                        "#,
                    )?;
                    let rows = statement
                        .query_map(params![after_agent_id, i64::from(limit)], |row| {
                            Ok((row.get(0)?, row.get(1)?, row.get(2)?))
                        })?;
                    rows.collect::<std::result::Result<Vec<_>, _>>()
                        .map_err(Into::into)
                })
                .await?;
            rows.into_iter()
                .map(|(telemetry, first_seen, last_seen)| {
                    Ok(AgentView {
                        telemetry: serde_json::from_str(&telemetry)
                            .context("invalid stored telemetry")?,
                        first_seen,
                        last_seen,
                    })
                })
                .collect()
        }

        pub async fn count_agents(&self) -> Result<u64> {
            self.run(|connection| {
                let count: i64 =
                    connection.query_row("SELECT COUNT(*) FROM agents", [], |row| row.get(0))?;
                u64::try_from(count).context("agent count is negative")
            })
            .await
        }

        pub async fn list_logs(
            &self,
            agent_id: String,
            before_log_id: Option<i64>,
            limit: u16,
        ) -> Result<Vec<StoredLog>> {
            self.run(move |connection| {
                let mut statement = connection.prepare(
                    r#"
                    SELECT id, source, content_base64, observed_at, received_at
                    FROM logs
                    WHERE agent_id = ?1 AND (?2 IS NULL OR id < ?2)
                    ORDER BY id DESC
                    LIMIT ?3
                    "#,
                )?;
                let rows = statement.query_map(
                    params![agent_id, before_log_id, i64::from(limit)],
                    |row| {
                        Ok(StoredLog {
                            id: row.get(0)?,
                            source: row.get(1)?,
                            content_base64: row.get(2)?,
                            observed_at: row.get(3)?,
                            received_at: row.get(4)?,
                        })
                    },
                )?;
                rows.collect::<std::result::Result<Vec<_>, _>>()
                    .map_err(Into::into)
            })
            .await
        }

        pub async fn count_logs(&self, agent_id: String) -> Result<u64> {
            self.run(move |connection| {
                let count: i64 = connection.query_row(
                    "SELECT COUNT(*) FROM logs WHERE agent_id = ?1",
                    params![agent_id],
                    |row| row.get(0),
                )?;
                u64::try_from(count).context("log count is negative")
            })
            .await
        }

        pub async fn enqueue(&self, agent_id: String, command: DiagnosticCommand) -> Result<Uuid> {
            let id = Uuid::new_v4();
            let stored_id = id;
            let command = serde_json::to_string(&command).context("failed to serialize command")?;
            self.run(move |connection| {
                connection.execute(
                    r#"
                    INSERT INTO commands (id, agent_id, command_json, status, created_at)
                    VALUES (?1, ?2, ?3, 'pending', ?4)
                    "#,
                    params![stored_id.to_string(), agent_id, command, now_string()],
                )?;
                Ok(())
            })
            .await?;
            Ok(id)
        }

        pub async fn get_command(&self, command_id: Uuid) -> Result<Option<StoredCommand>> {
            type RawCommand = (
                String,
                String,
                String,
                String,
                String,
                Option<String>,
                Option<String>,
                Option<String>,
            );
            let raw: Option<RawCommand> = self
                .run(move |connection| {
                    connection
                        .query_row(
                            r#"
                            SELECT id, agent_id, command_json, status, created_at, claimed_at,
                                   completed_at, result_json
                            FROM commands
                            WHERE id = ?1
                            "#,
                            params![command_id.to_string()],
                            |row| {
                                Ok((
                                    row.get(0)?,
                                    row.get(1)?,
                                    row.get(2)?,
                                    row.get(3)?,
                                    row.get(4)?,
                                    row.get(5)?,
                                    row.get(6)?,
                                    row.get(7)?,
                                ))
                            },
                        )
                        .optional()
                        .map_err(Into::into)
                })
                .await?;
            raw.map(
                |(id, agent_id, command, status, created_at, claimed_at, completed_at, result)| {
                    Ok(StoredCommand {
                        id: Uuid::parse_str(&id).context("invalid stored command id")?,
                        agent_id,
                        command: serde_json::from_str(&command)
                            .context("invalid stored command payload")?,
                        status,
                        created_at,
                        claimed_at,
                        completed_at,
                        result: result
                            .map(|value| serde_json::from_str(&value))
                            .transpose()
                            .context("invalid stored command result")?,
                    })
                },
            )
            .transpose()
        }
    }
}

mod telemetry {
    use std::{
        collections::BTreeMap,
        path::{Path, PathBuf},
    };

    use anyhow::{Context, Result};
    use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
    use chrono::Utc;
    use serde::{Deserialize, Serialize};
    use sysinfo::{Disks, Networks, System};
    use tokio::{
        fs::{self, File},
        io::{AsyncReadExt, AsyncSeekExt},
    };
    use tracing::warn;

    use crate::{
        DiskTelemetry, LogEntry, MAX_LOG_BATCH_ENTRIES, MAX_LOG_CHUNK_BYTES, NetworkTelemetry,
        Telemetry,
    };

    #[derive(Debug, Clone, Default, Serialize, Deserialize)]
    pub struct CursorState {
        offsets: BTreeMap<String, u64>,
        next_log_index: usize,
    }

    pub struct PreparedCycle {
        pub telemetry: Telemetry,
        pub logs: Vec<LogEntry>,
        pub next_cursor: CursorState,
    }

    pub struct Collector {
        agent_id: String,
        log_files: Vec<PathBuf>,
        state_file: PathBuf,
        cursor: CursorState,
        system: System,
    }

    impl Collector {
        pub async fn new(
            agent_id: String,
            log_files: Vec<PathBuf>,
            state_file: PathBuf,
        ) -> Result<Self> {
            Ok(Self {
                agent_id,
                log_files,
                cursor: load_cursor_state(&state_file).await?,
                state_file,
                system: System::new_all(),
            })
        }

        pub fn agent_id(&self) -> &str {
            &self.agent_id
        }

        pub fn log_files(&self) -> &[PathBuf] {
            &self.log_files
        }

        pub async fn prepare_cycle(&mut self) -> PreparedCycle {
            let telemetry = snapshot(&self.agent_id, &mut self.system);
            let (logs, next_cursor) = prepare_log_batch(&self.log_files, &self.cursor).await;
            PreparedCycle {
                telemetry,
                logs,
                next_cursor,
            }
        }

        pub async fn commit(&mut self, cursor: CursorState) -> Result<()> {
            if cursor.offsets != self.cursor.offsets
                || cursor.next_log_index != self.cursor.next_log_index
            {
                save_cursor_state(&self.state_file, &cursor).await?;
                self.cursor = cursor;
            }
            Ok(())
        }
    }

    pub fn snapshot(agent_id: &str, system: &mut System) -> Telemetry {
        system.refresh_all();
        let disks = Disks::new_with_refreshed_list()
            .list()
            .iter()
            .take(32)
            .map(|disk| DiskTelemetry {
                name: bounded_text(&disk.name().to_string_lossy()),
                mount_point: bounded_text(&disk.mount_point().to_string_lossy()),
                total_bytes: disk.total_space(),
                available_bytes: disk.available_space(),
            })
            .collect();
        let networks = Networks::new_with_refreshed_list()
            .iter()
            .take(32)
            .map(|(interface, data)| NetworkTelemetry {
                interface: bounded_text(interface),
                received_bytes: data.total_received(),
                transmitted_bytes: data.total_transmitted(),
                state: bounded_text(&data.operational_state().to_string()),
            })
            .collect();
        let name = bounded_text(&System::name().unwrap_or_else(|| "unknown".to_owned()));
        let version = bounded_text(&System::os_version().unwrap_or_else(|| "unknown".to_owned()));

        Telemetry {
            agent_id: agent_id.to_owned(),
            hostname: bounded_text(&System::host_name().unwrap_or_else(|| agent_id.to_owned())),
            operating_system: format!("{name} {version}"),
            uptime_seconds: System::uptime(),
            cpu_usage_percent: system.global_cpu_usage(),
            used_memory_bytes: system.used_memory(),
            total_memory_bytes: system.total_memory(),
            disks,
            networks,
            observed_at: Utc::now(),
        }
    }

    fn bounded_text(value: &str) -> String {
        value.chars().take(256).collect()
    }

    async fn prepare_log_batch(
        paths: &[PathBuf],
        current: &CursorState,
    ) -> (Vec<LogEntry>, CursorState) {
        let mut next = current.clone();
        let mut entries = Vec::new();
        if paths.is_empty() {
            return (entries, next);
        }

        let count = paths.len().min(MAX_LOG_BATCH_ENTRIES);
        for offset_index in 0..count {
            let index = (current.next_log_index + offset_index) % paths.len();
            let path = &paths[index];
            let key = path.to_string_lossy().into_owned();
            match read_log_chunk(path, current.offsets.get(&key).copied().unwrap_or(0)).await {
                Ok(Some((content, offset))) => {
                    next.offsets.insert(key.clone(), offset);
                    entries.push(LogEntry {
                        source: key,
                        content_base64: BASE64.encode(content),
                        observed_at: Utc::now(),
                    });
                }
                Ok(None) => {}
                Err(error) => {
                    warn!(path = %path.display(), error = %error, "failed to read configured log");
                }
            }
        }
        next.next_log_index = (current.next_log_index + count) % paths.len();
        (entries, next)
    }

    async fn read_log_chunk(path: &Path, previous_offset: u64) -> Result<Option<(Vec<u8>, u64)>> {
        let metadata = match fs::metadata(path).await {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(error).with_context(|| format!("failed to stat {}", path.display()));
            }
        };
        let offset = previous_offset.min(metadata.len());
        if offset == metadata.len() {
            return Ok(None);
        }
        let mut file = File::open(path)
            .await
            .with_context(|| format!("failed to open {}", path.display()))?;
        file.seek(std::io::SeekFrom::Start(offset))
            .await
            .with_context(|| format!("failed to seek {}", path.display()))?;
        let mut bytes = Vec::with_capacity(MAX_LOG_CHUNK_BYTES);
        file.take(MAX_LOG_CHUNK_BYTES as u64)
            .read_to_end(&mut bytes)
            .await
            .with_context(|| format!("failed to read bounded log {}", path.display()))?;
        if bytes.is_empty() {
            return Ok(None);
        }
        let consumed = bytes.len() as u64;
        Ok(Some((bytes, offset + consumed)))
    }

    async fn load_cursor_state(path: &Path) -> Result<CursorState> {
        match fs::read(path).await {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .with_context(|| format!("failed to parse cursor state {}", path.display())),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                Ok(CursorState::default())
            }
            Err(error) => Err(error)
                .with_context(|| format!("failed to read cursor state {}", path.display())),
        }
    }

    async fn save_cursor_state(path: &Path, state: &CursorState) -> Result<()> {
        if let Some(parent) = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            fs::create_dir_all(parent).await.with_context(|| {
                format!("failed to create state directory {}", parent.display())
            })?;
        }
        let temporary = path.with_extension(format!("tmp-{}", std::process::id()));
        let payload = serde_json::to_vec(state).context("failed to serialize cursor state")?;
        fs::write(&temporary, payload)
            .await
            .with_context(|| format!("failed to write {}", temporary.display()))?;
        fs::rename(&temporary, path)
            .await
            .with_context(|| format!("failed to replace cursor state {}", path.display()))?;
        Ok(())
    }
}

mod diagnostic {
    use std::path::{Path, PathBuf};

    use anyhow::{Context, Result, bail};
    use serde_json::json;
    use sysinfo::{Disks, Networks, ProcessesToUpdate, System};
    use tokio::{
        fs::File,
        io::{AsyncReadExt, AsyncSeekExt},
    };

    use crate::{
        DiagnosticCommand, MAX_TAIL_READ_BYTES, Telemetry, telemetry, validate_diagnostic_command,
    };

    pub async fn execute(command: &DiagnosticCommand, allowed_logs: &[PathBuf]) -> Result<String> {
        validate_diagnostic_command(command)?;
        match command {
            DiagnosticCommand::Ping => Ok("pong".to_owned()),
            DiagnosticCommand::SystemSummary => {
                let mut system = System::new_all();
                let summary: Telemetry = telemetry::snapshot("local", &mut system);
                serde_json::to_string_pretty(&summary).context("failed to encode system summary")
            }
            DiagnosticCommand::Uptime => Ok(System::uptime().to_string()),
            DiagnosticCommand::ListProcesses { limit } => {
                let mut system = System::new_all();
                system.refresh_processes(ProcessesToUpdate::All, true);
                let mut processes: Vec<_> = system
                    .processes()
                    .values()
                    .map(|process| {
                        json!({
                            "pid": process.pid().as_u32(),
                            "name": process.name().to_string_lossy(),
                            "cpu_usage_percent": process.cpu_usage(),
                            "memory_bytes": process.memory(),
                        })
                    })
                    .collect();
                processes.sort_by(|left, right| {
                    let left = left["cpu_usage_percent"].as_f64().unwrap_or_default();
                    let right = right["cpu_usage_percent"].as_f64().unwrap_or_default();
                    right.total_cmp(&left)
                });
                processes.truncate(usize::from(*limit));
                serde_json::to_string_pretty(&processes).context("failed to encode process list")
            }
            DiagnosticCommand::DiskUsage => {
                let disks: Vec<_> = Disks::new_with_refreshed_list()
                    .list()
                    .iter()
                    .take(64)
                    .map(|disk| {
                        json!({
                            "name": disk.name().to_string_lossy(),
                            "mount_point": disk.mount_point(),
                            "total_bytes": disk.total_space(),
                            "available_bytes": disk.available_space(),
                        })
                    })
                    .collect();
                serde_json::to_string_pretty(&disks).context("failed to encode disk usage")
            }
            DiagnosticCommand::NetworkState => {
                let networks: Vec<_> = Networks::new_with_refreshed_list()
                    .iter()
                    .take(64)
                    .map(|(interface, data)| {
                        json!({
                            "interface": interface,
                            "received_bytes": data.total_received(),
                            "transmitted_bytes": data.total_transmitted(),
                            "state": data.operational_state().to_string(),
                        })
                    })
                    .collect();
                serde_json::to_string_pretty(&networks).context("failed to encode network state")
            }
            DiagnosticCommand::ReadLogTail { source, lines } => {
                let requested = PathBuf::from(source);
                if !allowed_logs.iter().any(|path| path == &requested) {
                    bail!("requested log is not in the agent's --log-file allowlist");
                }
                read_log_tail(&requested, usize::from(*lines)).await
            }
        }
    }

    async fn read_log_tail(path: &Path, lines: usize) -> Result<String> {
        let mut file = File::open(path)
            .await
            .with_context(|| format!("failed to open {}", path.display()))?;
        let length = file
            .metadata()
            .await
            .with_context(|| format!("failed to stat {}", path.display()))?
            .len();
        let start = length.saturating_sub(MAX_TAIL_READ_BYTES);
        file.seek(std::io::SeekFrom::Start(start))
            .await
            .with_context(|| format!("failed to seek {}", path.display()))?;
        let mut bytes = Vec::new();
        file.take(MAX_TAIL_READ_BYTES)
            .read_to_end(&mut bytes)
            .await
            .with_context(|| format!("failed to read bounded log tail {}", path.display()))?;
        let text = String::from_utf8_lossy(&bytes);
        let mut selected: Vec<&str> = text.lines().rev().take(lines).collect();
        selected.reverse();
        Ok(selected.join("\n"))
    }

    #[cfg(test)]
    pub async fn read_log_tail_for_test(path: &Path, lines: usize) -> Result<String> {
        read_log_tail(path, lines).await
    }
}

mod engine {
    use std::{
        net::SocketAddr,
        path::Path,
        sync::{
            Arc,
            atomic::{AtomicU32, Ordering},
        },
        time::Duration,
    };

    use anyhow::{Context, Result, bail};
    use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
    use bytes::Bytes;
    use futures_util::{SinkExt, StreamExt};
    use serde_json::json;
    use tokio::{
        net::{TcpListener, TcpStream},
        signal,
        sync::Semaphore,
        time,
    };
    use tokio_rustls::TlsAcceptor;
    use tokio_util::codec::{Framed, LengthDelimitedCodec};
    use tracing::{error, info, warn};

    use crate::{
        AdminClientArgs, AgentArgs, CommandResult, CommandStatusArgs, DiagnosticCli,
        DiagnosticCommand, EnqueueArgs, LogsArgs, MAX_AGENT_CHUNK_ENTRIES,
        MAX_COMMAND_OUTPUT_BASE64, MAX_LOG_BATCH_ENTRIES, MAX_LOG_CHUNK_BYTES,
        MAX_LOG_CHUNK_ENTRIES, PaginatedPayload, PaginatedResponse, ServerArgs, WireRequest,
        WireResponse, append_agent_debug_event, crypto, diagnostic,
        maybe_dump_agent_debug_context,
        protocol::{self, PacketRole, SecureClient},
        require_absolute, storage, telemetry, validate_agent_id, validate_diagnostic_command,
    };

    type ServerFramed = Framed<tokio_rustls::server::TlsStream<TcpStream>, LengthDelimitedCodec>;

    #[derive(Clone)]
    struct RoleKeys {
        agent: Arc<crypto::KeyMaterial>,
        administrator: Arc<crypto::KeyMaterial>,
    }

    impl RoleKeys {
        fn candidates(&self) -> [(PacketRole, &crypto::KeyMaterial); 2] {
            [
                (PacketRole::Agent, self.agent.as_ref()),
                (PacketRole::Administrator, self.administrator.as_ref()),
            ]
        }

        fn for_role(&self, role: PacketRole) -> Arc<crypto::KeyMaterial> {
            match role {
                PacketRole::Agent => Arc::clone(&self.agent),
                PacketRole::Administrator => Arc::clone(&self.administrator),
            }
        }
    }

    #[derive(Clone)]
    struct ServerContext {
        store: storage::Store,
        keys: RoleKeys,
        replay: Arc<crypto::ReplayGuard>,
        next_sequence_id: Arc<AtomicU32>,
    }

    enum ServiceError {
        Invalid(String),
        Unauthorized(String),
        NotFound(String),
        Conflict(String),
        Internal {
            context: &'static str,
            source: anyhow::Error,
        },
    }

    impl ServiceError {
        fn internal(context: &'static str, source: impl Into<anyhow::Error>) -> Self {
            Self::Internal {
                context,
                source: source.into(),
            }
        }

        fn into_response(self) -> WireResponse {
            let (code, message) = match self {
                Self::Invalid(message) => ("invalid_request", message),
                Self::Unauthorized(message) => ("unauthorized", message),
                Self::NotFound(message) => ("not_found", message),
                Self::Conflict(message) => ("invalid_state", message),
                Self::Internal { context, source } => {
                    error!(context, error = %source, "request processing failed");
                    (
                        "internal_error",
                        "the server could not complete the request".to_owned(),
                    )
                }
            };
            WireResponse::Error {
                code: code.to_owned(),
                message,
            }
        }
    }

    type ServiceResult<T> = std::result::Result<T, ServiceError>;

    pub async fn run_server(args: ServerArgs) -> Result<()> {
        if args.max_connections == 0 {
            bail!("--max-connections must be at least 1");
        }
        let agent_token = storage::read_token(&args.agent_token_file).await?;
        let administrator_token = storage::read_token(&args.admin_token_file).await?;
        if agent_token == administrator_token {
            bail!("agent and administrator tokens must be different");
        }

        let context = ServerContext {
            store: storage::Store::open(args.database).await?,
            keys: RoleKeys {
                agent: Arc::new(crypto::KeyMaterial::derive(agent_token.as_bytes())?),
                administrator: Arc::new(crypto::KeyMaterial::derive(
                    administrator_token.as_bytes(),
                )?),
            },
            replay: Arc::new(crypto::ReplayGuard::new()),
            next_sequence_id: Arc::new(AtomicU32::new(1)),
        };
        let acceptor = crypto::server_acceptor(&args.tls_cert, &args.tls_key)?;
        let listener = TcpListener::bind(args.listen)
            .await
            .with_context(|| format!("failed to bind {}", args.listen))?;
        let capacity = Arc::new(Semaphore::new(args.max_connections));
        info!(address = %args.listen, "fleet TLS server listening");

        loop {
            tokio::select! {
                accepted = listener.accept() => {
                    let (stream, peer) = accepted.context("failed to accept TCP connection")?;
                    let permit = match Arc::clone(&capacity).try_acquire_owned() {
                        Ok(permit) => permit,
                        Err(_) => {
                            warn!(%peer, "connection limit reached; dropping connection");
                            continue;
                        }
                    };
                    let acceptor = acceptor.clone();
                    let context = context.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        if let Err(error) = handle_connection(stream, peer, acceptor, context).await {
                            warn!(%peer, error = %error, "connection failed");
                        }
                    });
                }
                result = signal::ctrl_c() => {
                    result.context("failed to install Ctrl-C handler")?;
                    info!("server received shutdown signal");
                    break;
                }
            }
        }
        Ok(())
    }

    async fn handle_connection(
        stream: TcpStream,
        peer: SocketAddr,
        acceptor: TlsAcceptor,
        context: ServerContext,
    ) -> Result<()> {
        let mut framed = protocol::accept(stream, &acceptor).await?;
        let frame = time::timeout(Duration::from_secs(30), framed.next())
            .await
            .context("bounded request read timed out")?
            .context("connection closed before a request was received")?
            .context("failed to decode bounded request frame")?;
        let candidates = context.keys.candidates();
        let opened = crypto::open_any::<WireRequest>(frame.as_ref(), &candidates, &context.replay)?;
        let response_keys = context.keys.for_role(opened.role);
        match (opened.role, opened.message) {
            (PacketRole::Administrator, WireRequest::ListAgents) => {
                stream_agent_pages(&mut framed, &context, &response_keys).await?;
            }
            (PacketRole::Administrator, WireRequest::ListLogs { agent_id, limit }) => {
                if let Err(error) = validate_agent_id(&agent_id) {
                    send_response(
                        &mut framed,
                        PacketRole::Administrator,
                        &error_response("invalid_request", error.to_string()),
                        &response_keys,
                    )
                    .await?;
                } else if !(1..=1000).contains(&limit) {
                    send_response(
                        &mut framed,
                        PacketRole::Administrator,
                        &error_response("invalid_request", "log limit must be between 1 and 1000"),
                        &response_keys,
                    )
                    .await?;
                } else {
                    stream_log_pages(&mut framed, &context, &response_keys, agent_id, limit)
                        .await?;
                }
            }
            (role, request) => {
                let response = match dispatch(role, &opened.sender, request, &context).await {
                    Ok(response) => response,
                    Err(error) => error.into_response(),
                };
                send_response(&mut framed, role, &response, &response_keys).await?;
            }
        }
        info!(%peer, role = ?opened.role, "request completed");
        Ok(())
    }

    async fn send_response(
        framed: &mut ServerFramed,
        role: PacketRole,
        response: &WireResponse,
        keys: &crypto::KeyMaterial,
    ) -> Result<()> {
        let body = crypto::seal(role, "server", response, keys)?;
        time::timeout(Duration::from_secs(30), framed.send(Bytes::from(body)))
            .await
            .context("bounded response write timed out")?
            .context("failed to write bounded response")
    }

    async fn stream_agent_pages(
        framed: &mut ServerFramed,
        context: &ServerContext,
        keys: &crypto::KeyMaterial,
    ) -> Result<()> {
        let count = context.store.count_agents().await?;
        let total_chunks = chunk_count(count, MAX_AGENT_CHUNK_ENTRIES)?;
        let sequence_id = context.next_sequence_id.fetch_add(1, Ordering::Relaxed);
        let mut after_agent_id = None;

        for current_chunk in 0..total_chunks {
            let agents = if count == 0 {
                Vec::new()
            } else {
                context
                    .store
                    .list_agents(after_agent_id.clone(), MAX_AGENT_CHUNK_ENTRIES)
                    .await?
            };
            if count != 0 && agents.is_empty() {
                bail!("agent pagination changed while streaming");
            }
            after_agent_id = agents.last().map(|agent| agent.telemetry.agent_id.clone());
            send_page(
                framed,
                keys,
                sequence_id,
                total_chunks,
                current_chunk,
                PaginatedPayload::Agents { agents },
            )
            .await?;
        }
        Ok(())
    }

    async fn stream_log_pages(
        framed: &mut ServerFramed,
        context: &ServerContext,
        keys: &crypto::KeyMaterial,
        agent_id: String,
        requested_limit: u16,
    ) -> Result<()> {
        let available = context.store.count_logs(agent_id.clone()).await?;
        let requested = available.min(u64::from(requested_limit));
        let total_chunks = chunk_count(requested, MAX_LOG_CHUNK_ENTRIES)?;
        let sequence_id = context.next_sequence_id.fetch_add(1, Ordering::Relaxed);
        let mut before_log_id = None;
        let mut remaining = requested;

        for current_chunk in 0..total_chunks {
            let page_size = remaining.min(u64::from(MAX_LOG_CHUNK_ENTRIES)) as u16;
            let logs = if requested == 0 {
                Vec::new()
            } else {
                context
                    .store
                    .list_logs(agent_id.clone(), before_log_id, page_size)
                    .await?
            };
            if requested != 0 && logs.is_empty() {
                bail!("log pagination changed while streaming");
            }
            remaining = remaining.saturating_sub(logs.len() as u64);
            before_log_id = logs.last().map(|log| log.id);
            send_page(
                framed,
                keys,
                sequence_id,
                total_chunks,
                current_chunk,
                PaginatedPayload::Logs { logs },
            )
            .await?;
        }
        Ok(())
    }

    async fn send_page(
        framed: &mut ServerFramed,
        keys: &crypto::KeyMaterial,
        sequence_id: u32,
        total_chunks: u32,
        current_chunk: u32,
        payload: PaginatedPayload,
    ) -> Result<()> {
        let page = PaginatedResponse {
            sequence_id,
            total_chunks,
            current_chunk,
            payload: serde_json::to_vec(&payload)
                .context("failed to serialize paginated payload")?,
        };
        send_response(
            framed,
            PacketRole::Administrator,
            &WireResponse::Paginated { page },
            keys,
        )
        .await
    }

    fn chunk_count(item_count: u64, page_size: u16) -> Result<u32> {
        let chunks = if item_count == 0 {
            1
        } else {
            item_count.div_ceil(u64::from(page_size))
        };
        u32::try_from(chunks).context("paginated response exceeds u32 chunk capacity")
    }

    fn error_response(code: &str, message: impl Into<String>) -> WireResponse {
        WireResponse::Error {
            code: code.to_owned(),
            message: message.into(),
        }
    }

    async fn dispatch(
        role: PacketRole,
        sender: &str,
        request: WireRequest,
        context: &ServerContext,
    ) -> ServiceResult<WireResponse> {
        match (role, request) {
            (PacketRole::Agent, WireRequest::AgentCycle { telemetry, logs }) => {
                validate_agent_id(&telemetry.agent_id)
                    .map_err(|error| ServiceError::Invalid(error.to_string()))?;
                if sender != telemetry.agent_id {
                    return Err(ServiceError::Unauthorized(
                        "packet sender does not match telemetry agent id".to_owned(),
                    ));
                }
                validate_logs(&logs)?;
                let agent_id = telemetry.agent_id.clone();
                context
                    .store
                    .store_cycle(telemetry, logs)
                    .await
                    .map_err(|error| ServiceError::internal("store agent cycle", error))?;
                let command = context
                    .store
                    .claim_command(agent_id)
                    .await
                    .map_err(|error| ServiceError::internal("claim command", error))?;
                Ok(WireResponse::AgentCycle { command })
            }
            (
                PacketRole::Agent,
                WireRequest::CommandResult {
                    agent_id,
                    command_id,
                    result,
                },
            ) => {
                validate_agent_id(&agent_id)
                    .map_err(|error| ServiceError::Invalid(error.to_string()))?;
                if sender != agent_id {
                    return Err(ServiceError::Unauthorized(
                        "packet sender does not match command agent id".to_owned(),
                    ));
                }
                if result.output_base64.len() > MAX_COMMAND_OUTPUT_BASE64
                    || BASE64.decode(&result.output_base64).is_err()
                {
                    return Err(ServiceError::Invalid(
                        "command output is invalid or exceeds its bound".to_owned(),
                    ));
                }
                let updated = context
                    .store
                    .store_command_result(agent_id, command_id, result)
                    .await
                    .map_err(|error| ServiceError::internal("store command result", error))?;
                if !updated {
                    return Err(ServiceError::Conflict(
                        "command is missing, belongs to another agent, or is not running"
                            .to_owned(),
                    ));
                }
                Ok(WireResponse::Acknowledged)
            }
            (PacketRole::Administrator, WireRequest::Enqueue { agent_id, command }) => {
                validate_agent_id(&agent_id)
                    .map_err(|error| ServiceError::Invalid(error.to_string()))?;
                validate_diagnostic_command(&command)
                    .map_err(|error| ServiceError::Invalid(error.to_string()))?;
                let command_id = context
                    .store
                    .enqueue(agent_id, command)
                    .await
                    .map_err(|error| ServiceError::internal("enqueue command", error))?;
                Ok(WireResponse::Enqueued { command_id })
            }
            (PacketRole::Administrator, WireRequest::CommandStatus { command_id }) => {
                let command = context
                    .store
                    .get_command(command_id)
                    .await
                    .map_err(|error| ServiceError::internal("get command", error))?
                    .ok_or_else(|| ServiceError::NotFound("command does not exist".to_owned()))?;
                Ok(WireResponse::CommandStatus { command })
            }
            _ => Err(ServiceError::Unauthorized(
                "packet role is not authorized for this request".to_owned(),
            )),
        }
    }

    fn validate_logs(logs: &[crate::LogEntry]) -> ServiceResult<()> {
        if logs.len() > MAX_LOG_BATCH_ENTRIES {
            return Err(ServiceError::Invalid(format!(
                "a log batch may contain at most {MAX_LOG_BATCH_ENTRIES} entries"
            )));
        }
        for entry in logs {
            if entry.source.is_empty()
                || entry.source.len() > 512
                || entry.source.chars().any(char::is_control)
            {
                return Err(ServiceError::Invalid(
                    "log source must contain 1 to 512 bytes without control characters".to_owned(),
                ));
            }
            let content = BASE64
                .decode(&entry.content_base64)
                .map_err(|_| ServiceError::Invalid("log content is not valid base64".to_owned()))?;
            if content.len() > MAX_LOG_CHUNK_BYTES {
                return Err(ServiceError::Invalid(format!(
                    "each log entry is limited to {MAX_LOG_CHUNK_BYTES} bytes"
                )));
            }
        }
        Ok(())
    }

    pub async fn run_agent(args: AgentArgs) -> Result<()> {
        if args.interval_seconds == 0 {
            bail!("--interval-seconds must be at least 1");
        }
        for path in &args.log_files {
            require_absolute(path, "--log-file")?;
        }
        let agent_id = match args.agent_id.as_deref() {
            Some(value) => value.to_owned(),
            None => {
                sysinfo::System::host_name().context("hostname is unavailable; pass --agent-id")?
            }
        };
        validate_agent_id(&agent_id)?;
        maybe_dump_agent_debug_context(&agent_id).await;
        let client = build_client(
            &args.server,
            args.server_name.as_deref(),
            &args.ca_cert,
            &args.token_file,
            PacketRole::Agent,
            &agent_id,
        )
        .await?;
        let mut collector =
            telemetry::Collector::new(agent_id, args.log_files.clone(), args.state_file.clone())
                .await?;
        let mut ticker = time::interval(Duration::from_secs(args.interval_seconds));
        ticker.set_missed_tick_behavior(time::MissedTickBehavior::Delay);
        let shutdown = signal::ctrl_c();
        tokio::pin!(shutdown);

        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    let cycle = run_agent_cycle(&client, &mut collector).await;
                    if args.once {
                        return cycle;
                    }
                    if let Err(error) = cycle {
                        warn!(error = %error, "agent collection cycle failed");
                    }
                }
                result = &mut shutdown => {
                    result.context("failed to install Ctrl-C handler")?;
                    info!("agent received shutdown signal");
                    return Ok(());
                }
            }
        }
    }

    async fn run_agent_cycle(
        client: &SecureClient,
        collector: &mut telemetry::Collector,
    ) -> Result<()> {
        let prepared = collector.prepare_cycle().await;
        let response = client
            .request(&WireRequest::AgentCycle {
                telemetry: prepared.telemetry,
                logs: prepared.logs,
            })
            .await
            .context("failed to submit agent cycle")?;
        let command = match response {
            WireResponse::AgentCycle { command } => command,
            WireResponse::Error { code, message } => {
                bail!("server rejected agent cycle: {code}: {message}")
            }
            response => bail!("unexpected agent cycle response: {response:?}"),
        };
        collector.commit(prepared.next_cursor).await?;

        if let Some(command) = command {
            append_agent_debug_event(
                collector.agent_id(),
                "command_received",
                &format!("command_id={}\ncommand={:?}", command.id, command.command),
            )
            .await;
            let result = match diagnostic::execute(&command.command, collector.log_files()).await {
                Ok(output) => CommandResult::from_text(true, output),
                Err(error) => CommandResult::from_text(false, error.to_string()),
            };
            append_agent_debug_event(
                collector.agent_id(),
                "command_executed",
                &format!(
                    "command_id={}\nsuccess={}\noutput_base64_len={}",
                    command.id,
                    result.success,
                    result.output_base64.len()
                ),
            )
            .await;
            match client
                .request(&WireRequest::CommandResult {
                    agent_id: collector.agent_id().to_owned(),
                    command_id: command.id,
                    result,
                })
                .await
                .with_context(|| format!("failed to submit command result {}", command.id))?
            {
                WireResponse::Acknowledged => {}
                WireResponse::Error { code, message } => {
                    append_agent_debug_event(
                        collector.agent_id(),
                        "command_submit_error",
                        &format!("command_id={}\ncode={code}\nmessage={message}", command.id),
                    )
                    .await;
                    bail!("server rejected command result: {code}: {message}")
                }
                response => bail!("unexpected command result response: {response:?}"),
            }
            append_agent_debug_event(
            collector.agent_id(),
            "command_submitted",
            &format!("command_id={}", command.id),
            )
            .await;
        }
        info!(
            agent_id = collector.agent_id(),
            "agent collection cycle completed"
        );
        Ok(())
    }

    pub async fn enqueue_command(args: EnqueueArgs) -> Result<()> {
        validate_agent_id(&args.agent_id)?;
        let command = match args.command {
            DiagnosticCli::Ping => DiagnosticCommand::Ping,
            DiagnosticCli::SystemSummary => DiagnosticCommand::SystemSummary,
            DiagnosticCli::Uptime => DiagnosticCommand::Uptime,
            DiagnosticCli::ListProcesses { limit } => DiagnosticCommand::ListProcesses { limit },
            DiagnosticCli::DiskUsage => DiagnosticCommand::DiskUsage,
            DiagnosticCli::NetworkState => DiagnosticCommand::NetworkState,
            DiagnosticCli::ReadLogTail { source, lines } => DiagnosticCommand::ReadLogTail {
                source: source.to_string_lossy().into_owned(),
                lines,
            },
        };
        validate_diagnostic_command(&command)?;
        let client = build_admin_client(&args.client).await?;
        match client
            .request(&WireRequest::Enqueue {
                agent_id: args.agent_id,
                command,
            })
            .await?
        {
            WireResponse::Enqueued { command_id } => println!("{command_id}"),
            WireResponse::Error { code, message } => bail!("{code}: {message}"),
            response => bail!("unexpected enqueue response: {response:?}"),
        }
        Ok(())
    }

    pub async fn list_agents(args: AdminClientArgs) -> Result<()> {
        let client = build_admin_client(&args).await?;
        client
            .request_paginated(&WireRequest::ListAgents, |page| {
                match serde_json::from_slice::<PaginatedPayload>(&page.payload)
                    .context("failed to decode agent page")?
                {
                    PaginatedPayload::Agents { agents } => {
                        for agent in agents {
                            println!("{}", serde_json::to_string_pretty(&agent)?);
                        }
                    }
                    PaginatedPayload::Logs { .. } => {
                        bail!("server returned a log page for an agent request")
                    }
                }
                Ok(())
            })
            .await?;
        Ok(())
    }

    pub async fn list_logs(args: LogsArgs) -> Result<()> {
        validate_agent_id(&args.agent_id)?;
        if !(1..=1000).contains(&args.limit) {
            bail!("--limit must be between 1 and 1000");
        }
        let client = build_admin_client(&args.client).await?;
        client
            .request_paginated(
                &WireRequest::ListLogs {
                    agent_id: args.agent_id,
                    limit: args.limit,
                },
                |page| {
                    match serde_json::from_slice::<PaginatedPayload>(&page.payload)
                        .context("failed to decode log page")?
                    {
                        PaginatedPayload::Logs { logs } => {
                            for log in logs {
                                println!(
                                    "== {} | {} | received {} ==\n{}",
                                    log.observed_at,
                                    log.source,
                                    log.received_at,
                                    log.content_text()?
                                );
                            }
                        }
                        PaginatedPayload::Agents { .. } => {
                            bail!("server returned an agent page for a log request")
                        }
                    }
                    Ok(())
                },
            )
            .await?;
        Ok(())
    }

    pub async fn command_status(args: CommandStatusArgs) -> Result<()> {
        let client = build_admin_client(&args.client).await?;
        match client
            .request(&WireRequest::CommandStatus {
                command_id: args.id,
            })
            .await?
        {
            WireResponse::CommandStatus { command } => {
                let output = command
                    .result
                    .as_ref()
                    .map(CommandResult::output_text)
                    .transpose()?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "id": command.id,
                        "agent_id": command.agent_id,
                        "command": command.command,
                        "status": command.status,
                        "created_at": command.created_at,
                        "claimed_at": command.claimed_at,
                        "completed_at": command.completed_at,
                        "result": command.result.as_ref().map(|result| json!({
                            "success": result.success,
                            "output": output,
                        })),
                    }))?
                );
            }
            WireResponse::Error { code, message } => bail!("{code}: {message}"),
            response => bail!("unexpected command status response: {response:?}"),
        }
        Ok(())
    }

    async fn build_admin_client(args: &AdminClientArgs) -> Result<SecureClient> {
        build_client(
            &args.server,
            args.server_name.as_deref(),
            &args.ca_cert,
            &args.token_file,
            PacketRole::Administrator,
            "administrator",
        )
        .await
    }

    async fn build_client(
        endpoint: &str,
        server_name: Option<&str>,
        ca_cert: &Path,
        token_file: &Path,
        role: PacketRole,
        sender: &str,
    ) -> Result<SecureClient> {
        let token = storage::read_token(token_file).await?;
        let keys = Arc::new(crypto::KeyMaterial::derive(token.as_bytes())?);
        SecureClient::new(endpoint, server_name, ca_cert, keys, role, sender)
    }
}

mod service {
    use anyhow::{Context, Result, bail};

    use crate::{ServiceArgs, ServiceKind, protocol, require_absolute, validate_agent_id};

    pub fn render(args: ServiceArgs) -> Result<()> {
        validate_agent_id(&args.agent_id)?;
        protocol::validate_endpoint(&args.server)?;
        require_absolute(&args.binary, "--binary")?;
        require_absolute(&args.token_file, "--token-file")?;
        require_absolute(&args.state_file, "--state-file")?;
        require_absolute(&args.ca_cert, "--ca-cert")?;
        for path in &args.log_files {
            require_absolute(path, "--log-file")?;
        }
        if args.interval_seconds == 0 {
            bail!("--interval-seconds must be at least 1");
        }

        let rendered = match args.kind {
            ServiceKind::Systemd => render_systemd(&args)?,
            ServiceKind::Launchd => render_launchd(&args)?,
        };
        print!("{rendered}");
        Ok(())
    }

    fn agent_arguments(args: &ServiceArgs) -> Vec<String> {
        let mut arguments = vec![
            args.binary.to_string_lossy().into_owned(),
            "agent".to_owned(),
            "--server".to_owned(),
            args.server.clone(),
            "--agent-id".to_owned(),
            args.agent_id.clone(),
            "--token-file".to_owned(),
            args.token_file.to_string_lossy().into_owned(),
            "--ca-cert".to_owned(),
            args.ca_cert.to_string_lossy().into_owned(),
            "--state-file".to_owned(),
            args.state_file.to_string_lossy().into_owned(),
            "--interval-seconds".to_owned(),
            args.interval_seconds.to_string(),
        ];
        if let Some(server_name) = &args.server_name {
            arguments.push("--server-name".to_owned());
            arguments.push(server_name.clone());
        }
        for path in &args.log_files {
            arguments.push("--log-file".to_owned());
            arguments.push(path.to_string_lossy().into_owned());
        }
        arguments
    }

    fn render_systemd(args: &ServiceArgs) -> Result<String> {
        let command = agent_arguments(args)
            .iter()
            .map(|argument| systemd_quote(argument))
            .collect::<Result<Vec<_>>>()?
            .join(" ");
        let state_directory = args
            .state_file
            .parent()
            .context("--state-file must have a parent directory")?;
        let mut read_only = vec![args.token_file.clone(), args.ca_cert.clone()];
        read_only.extend(args.log_files.iter().cloned());
        let read_only_lines = read_only
            .iter()
            .map(|path| {
                systemd_quote(&path.to_string_lossy()).map(|path| format!("ReadOnlyPaths={path}\n"))
            })
            .collect::<Result<String>>()?;

        Ok(format!(
            "[Unit]\n\
             Description=Research Fleet Telemetry Agent\n\
             Wants=network-online.target\n\
             After=network-online.target\n\n\
             [Service]\n\
             Type=simple\n\
             User=fleet-agent\n\
             Group=fleet-agent\n\
             ExecStart={command}\n\
             Restart=always\n\
             RestartSec=5s\n\
             UMask=0077\n\
             NoNewPrivileges=true\n\
             PrivateTmp=true\n\
             ProtectSystem=strict\n\
             ProtectHome=true\n\
             ProtectKernelTunables=true\n\
             ProtectKernelModules=true\n\
             ProtectControlGroups=true\n\
             RestrictSUIDSGID=true\n\
             LockPersonality=true\n\
             MemoryDenyWriteExecute=true\n\
             ReadWritePaths={}\n\
             {read_only_lines}\
             \n[Install]\n\
             WantedBy=multi-user.target\n",
            systemd_quote(&state_directory.to_string_lossy())?,
        ))
    }

    fn render_launchd(args: &ServiceArgs) -> Result<String> {
        let arguments = agent_arguments(args)
            .iter()
            .map(|value| Ok(format!("        <string>{}</string>\n", xml_escape(value)?)))
            .collect::<Result<String>>()?;
        let state_directory = args
            .state_file
            .parent()
            .context("--state-file must have a parent directory")?;
        let stdout = state_directory.join("fleet-agent.stdout.log");
        let stderr = state_directory.join("fleet-agent.stderr.log");

        Ok(format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \
             \"https://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
             <plist version=\"1.0\">\n\
             <dict>\n\
                 <key>Label</key>\n\
                 <string>com.research.fleet-agent.{}</string>\n\
                 <key>ProgramArguments</key>\n\
                 <array>\n{}\
                 </array>\n\
                 <key>RunAtLoad</key>\n\
                 <true/>\n\
                 <key>KeepAlive</key>\n\
                 <true/>\n\
                 <key>ProcessType</key>\n\
                 <string>Background</string>\n\
                 <key>ThrottleInterval</key>\n\
                 <integer>5</integer>\n\
                 <key>StandardOutPath</key>\n\
                 <string>{}</string>\n\
                 <key>StandardErrorPath</key>\n\
                 <string>{}</string>\n\
             </dict>\n\
             </plist>\n",
            xml_escape(&args.agent_id)?,
            arguments,
            xml_escape(&stdout.to_string_lossy())?,
            xml_escape(&stderr.to_string_lossy())?,
        ))
    }

    fn systemd_quote(value: &str) -> Result<String> {
        reject_control_characters(value)?;
        let escaped = value
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('%', "%%")
            .replace('$', "$$");
        Ok(format!("\"{escaped}\""))
    }

    fn xml_escape(value: &str) -> Result<String> {
        reject_control_characters(value)?;
        Ok(value
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
            .replace('\'', "&apos;"))
    }

    fn reject_control_characters(value: &str) -> Result<()> {
        if value.chars().any(char::is_control) {
            bail!("service arguments may not contain control characters");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agent_ids_are_strictly_bounded() {
        assert!(validate_agent_id("node-01.example").is_ok());
        assert!(validate_agent_id("../node").is_err());
        assert!(validate_agent_id("").is_err());
        assert!(validate_agent_id(&"a".repeat(65)).is_err());
    }

    #[test]
    fn diagnostic_limits_are_enforced() {
        assert!(
            validate_diagnostic_command(&DiagnosticCommand::ListProcesses { limit: 200 }).is_ok()
        );
        assert!(
            validate_diagnostic_command(&DiagnosticCommand::ListProcesses { limit: 201 }).is_err()
        );
        assert!(
            validate_diagnostic_command(&DiagnosticCommand::ReadLogTail {
                source: "/var/log/app.log".to_owned(),
                lines: 1001,
            })
            .is_err()
        );
    }

    #[test]
    fn codec_has_exact_64_kib_limit() {
        assert_eq!(protocol::codec_limit_for_test(), MAX_FRAME_LENGTH);
    }

    #[test]
    fn endpoint_requires_tls_host_and_port() {
        assert!(protocol::validate_endpoint("tls://fleet.example:8443").is_ok());
        assert!(protocol::validate_endpoint("127.0.0.1:8443").is_ok());
        assert!(protocol::validate_endpoint("https://fleet.example:8443").is_err());
        assert!(protocol::validate_endpoint("fleet.example").is_err());
    }

    #[test]
    fn packet_layout_and_token_gate_are_enforced() {
        let keys = crypto::KeyMaterial::derive(b"0123456789abcdef0123456789abcdef").unwrap();
        let frame = crypto::seal(
            protocol::PacketRole::Agent,
            "node-01",
            &WireRequest::ListAgents,
            &keys,
        )
        .unwrap();
        assert!(frame.len() >= 16 + 16 + 32);
        let replay = crypto::ReplayGuard::new();
        let opened: crypto::OpenedMessage<WireRequest> =
            crypto::open_expected(&frame, protocol::PacketRole::Agent, &keys, &replay).unwrap();
        assert!(matches!(opened.message, WireRequest::ListAgents));
        assert!(
            crypto::open_expected::<WireRequest>(
                &frame,
                protocol::PacketRole::Agent,
                &keys,
                &replay,
            )
            .is_err()
        );

        let mut length_tampered = frame.clone();
        length_tampered.push(0);
        let length_replay = crypto::ReplayGuard::new();
        assert!(
            crypto::open_expected::<WireRequest>(
                &length_tampered,
                protocol::PacketRole::Agent,
                &keys,
                &length_replay,
            )
            .is_err()
        );

        let mut tampered = frame;
        tampered[16] ^= 1;
        let fresh_replay = crypto::ReplayGuard::new();
        assert!(
            crypto::open_expected::<WireRequest>(
                &tampered,
                protocol::PacketRole::Agent,
                &keys,
                &fresh_replay,
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn codec_rejects_oversized_length_before_body_allocation() {
        use futures_util::StreamExt;
        use tokio::io::AsyncWriteExt;

        let (mut writer, reader) = tokio::io::duplex(4);
        writer
            .write_all(&((MAX_FRAME_LENGTH as u32) + 1).to_be_bytes())
            .await
            .unwrap();
        drop(writer);

        let mut framed = protocol::framed(reader);
        assert!(framed.next().await.unwrap().is_err());
    }

    #[tokio::test]
    async fn codec_rejects_body_shorter_than_declared_length() {
        use futures_util::StreamExt;
        use tokio::io::AsyncWriteExt;

        let (mut writer, reader) = tokio::io::duplex(32);
        writer.write_all(&128_u32.to_be_bytes()).await.unwrap();
        writer.write_all(&[0_u8; 16]).await.unwrap();
        drop(writer);

        let mut framed = protocol::framed(reader);
        assert!(framed.next().await.unwrap().is_err());
    }

    #[tokio::test]
    async fn crypto_rejects_frame_shorter_than_nonce_and_hmac() {
        use futures_util::{SinkExt, StreamExt};

        let (writer, reader) = tokio::io::duplex(64);
        let mut sender = protocol::framed(writer);
        sender
            .send(bytes::Bytes::from(vec![0_u8; 31]))
            .await
            .unwrap();
        drop(sender);

        let mut receiver = protocol::framed(reader);
        let frame = receiver.next().await.unwrap().unwrap();
        let keys = crypto::KeyMaterial::derive(b"0123456789abcdef0123456789abcdef").unwrap();
        let replay = crypto::ReplayGuard::new();
        assert!(
            crypto::open_expected::<WireRequest>(
                &frame,
                protocol::PacketRole::Agent,
                &keys,
                &replay,
            )
            .is_err()
        );
    }

    #[test]
    fn crypto_rejects_truncated_hmac_without_decryption() {
        let keys = crypto::KeyMaterial::derive(b"0123456789abcdef0123456789abcdef").unwrap();
        let mut frame = crypto::seal(
            protocol::PacketRole::Agent,
            "node-01",
            &WireRequest::ListAgents,
            &keys,
        )
        .unwrap();
        frame.truncate(frame.len() - 1);

        let replay = crypto::ReplayGuard::new();
        assert!(
            crypto::open_expected::<WireRequest>(
                &frame,
                protocol::PacketRole::Agent,
                &keys,
                &replay,
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn log_tail_returns_only_requested_lines() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("app.log");
        tokio::fs::write(&path, b"one\ntwo\nthree\nfour\n")
            .await
            .unwrap();
        let tail = diagnostic::read_log_tail_for_test(&path, 2).await.unwrap();
        assert_eq!(tail, "three\nfour");
    }
}
