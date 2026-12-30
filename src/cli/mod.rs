pub mod args;
mod validate;

use clap::{Parser, Subcommand, ValueEnum};
use clap_complete::Shell;
use std::path::PathBuf;

const ROOT_AFTER_HELP: &str = "\
JSON FIELDS (bare invocation)
  sessions, auth, registries

EXAMPLES
  tea-mcp                                     Overview of live sessions, auth & registries
  tea-mcp registry search \"github\" --json     Discover MCP servers from configured registries
  tea-mcp session connect mcp.example.com     Start a persistent session
  tea-mcp grep \"search\" --json                Find matching tools across all sessions
  tea-mcp tool call -s example search q:=mcp  Call a tool with typed args
  tea-mcp help --skill                        Print concise AI agent guide";

#[derive(Debug, Parser)]
#[command(
    name = "tea-mcp",
    version,
    about = "Universal MCP CLI client for AI agents and developers.",
    disable_help_subcommand = true,
    after_help = ROOT_AFTER_HELP
)]
pub struct Cli {
    #[arg(short = 's', long = "session", global = true, env = "TEA_MCP_SESSION")]
    pub session: Option<String>,

    #[arg(
        long = "json",
        global = true,
        env = "TEA_MCP_JSON",
        value_parser = clap::builder::BoolishValueParser::new()
    )]
    pub json: bool,

    #[arg(long = "fields", global = true, value_delimiter = ',')]
    pub fields: Option<Vec<String>>,

    #[arg(
        long = "timeout",
        global = true,
        default_value_t = 60,
        env = "TEA_MCP_TIMEOUT"
    )]
    pub timeout: u64,

    #[arg(long = "max-chars", global = true, env = "TEA_MCP_MAX_CHARS")]
    pub max_chars: Option<usize>,

    #[arg(
        long = "color",
        global = true,
        value_enum,
        default_value_t = CliColorMode::Auto,
        env = "TEA_MCP_COLOR"
    )]
    pub color: CliColorMode,

    #[arg(
        long = "no-prompt",
        global = true,
        env = "TEA_MCP_NO_PROMPT",
        value_parser = clap::builder::BoolishValueParser::new()
    )]
    pub no_prompt: bool,

    #[arg(
        long = "credential-store",
        global = true,
        value_enum,
        env = "TEA_MCP_CREDENTIAL_STORE"
    )]
    pub credential_store: Option<CliCredentialStore>,

    #[arg(long = "insecure", global = true)]
    pub insecure: bool,

    #[arg(
        short = 'v',
        long = "verbose",
        global = true,
        env = "TEA_MCP_VERBOSE",
        value_parser = clap::builder::BoolishValueParser::new()
    )]
    pub verbose: bool,

    #[arg(long = "skill", hide = true)]
    pub skill_alias: bool,

    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Debug, Clone, Copy, ValueEnum, PartialEq, Eq)]
pub enum CliColorMode {
    Auto,
    Always,
    Never,
}

#[derive(Debug, Clone, Copy, ValueEnum, PartialEq, Eq)]
pub enum CliCredentialStore {
    Keychain,
    #[value(name = "encrypted-file")]
    EncryptedFile,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Manage persistent MCP server sessions and bridges
    #[command(alias = "s")]
    Session {
        #[command(subcommand)]
        action: SessionAction,
    },
    /// Manage OAuth 2.1 and bearer token authentication profiles
    Auth {
        #[command(subcommand)]
        action: AuthAction,
    },
    /// Discover MCP servers from standard MCP Registry (v0.1) endpoints
    #[command(alias = "reg")]
    Registry {
        #[command(subcommand)]
        action: RegistryAction,
    },
    /// Discover and call MCP tools
    #[command(alias = "t")]
    Tool {
        #[command(subcommand)]
        action: ToolAction,
    },
    /// Inspect and read MCP resources and templates
    #[command(alias = "r")]
    Resource {
        #[command(subcommand)]
        action: ResourceAction,
    },
    /// List and render MCP prompts
    #[command(alias = "p")]
    Prompt {
        #[command(subcommand)]
        action: PromptAction,
    },
    /// Search tools, instructions, resources, and prompts across sessions
    Grep(GrepArgs),
    /// Clean up stale bridges, logs, sessions, or auth profiles
    Clean(CleanArgs),
    /// Generate shell completion scripts (bash, zsh, fish, powershell)
    Completion { shell: Shell },
    /// Show help for a command (use --skill for the AI agent guide)
    Help {
        #[arg(long = "skill")]
        skill: bool,
        command: Vec<String>,
    },
    #[command(name = "__bridge", hide = true)]
    Bridge {
        #[arg(long = "session")]
        session: String,
        #[arg(long = "state-dir")]
        state_dir: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
pub enum SessionAction {
    /// Connect to an MCP server and start a persistent background bridge
    Connect(SessionConnectArgs),
    /// Idempotently ensure a persistent background bridge matches a stdin JSON config
    Ensure(SessionEnsureArgs),
    /// Attach to a live session bridge as a standard MCP stdio JSON-RPC server
    Attach(SessionAttachArgs),
    /// List all sessions and their health status
    #[command(alias = "ls")]
    List,
    /// Show session details, server capabilities, auth profile, and proxy URL
    Show { name: Option<String> },
    /// Probe session connectivity and round-trip latency
    Ping { name: Option<String> },
    /// Read bridge logs for a session
    Logs(SessionLogsArgs),
    /// Set remote MCP server log level (legacy <= 2025-11-25 servers)
    #[command(name = "log-level")]
    LogLevel { level: String, name: Option<String> },
    /// Restart a session bridge
    Restart { name: Option<String> },
    /// Close a session and stop its bridge and optional proxy
    Close {
        name: Option<String>,
        #[arg(long = "all")]
        all: bool,
        #[arg(long = "yes")]
        yes: bool,
    },
}

#[derive(Debug, clap::Args)]
#[command(
    after_help = "JSON FIELDS\n  name, status, transport, target, protocolVersion, serverInfo, capabilities, profile, proxyUrl, toolCount"
)]
pub struct SessionConnectArgs {
    pub target: Option<String>,
    #[arg(short = 'n', long = "name")]
    pub name: Option<String>,
    #[arg(short = 'H', long = "header")]
    pub headers: Vec<String>,
    #[arg(long = "profile")]
    pub profile: Option<String>,
    #[arg(long = "no-profile")]
    pub no_profile: bool,
    #[arg(long = "stdio")]
    pub stdio: bool,
    #[arg(long = "trust-cwd-config")]
    pub trust_cwd_config: bool,
    #[arg(long = "registry")]
    pub registry: Option<String>,
    #[arg(long = "proxy")]
    pub proxy: Option<String>,
    #[arg(long = "proxy-bearer-token-stdin")]
    pub proxy_bearer_token_stdin: bool,
}

#[derive(Debug, clap::Args)]
#[command(
    after_help = "JSON FIELDS\n  name, status, protocolVersion, profile, authGrant, authProvider, authServerUrl, authOriginFallback, authExpiresAt, metadata"
)]
pub struct SessionEnsureArgs {
    #[arg(long = "from-stdin")]
    pub from_stdin: bool,
}

#[derive(Debug, clap::Args)]
pub struct SessionAttachArgs {
    pub name: Option<String>,
    #[arg(long = "stdio")]
    pub stdio: bool,
}

#[derive(Debug, clap::Args)]
pub struct SessionLogsArgs {
    pub name: Option<String>,
    #[arg(short = 'n', long = "lines", default_value_t = 50)]
    pub lines: usize,
    #[arg(long = "follow")]
    pub follow: bool,
    #[arg(long = "since")]
    pub since: Option<String>,
}

#[derive(Debug, Subcommand)]
pub enum AuthAction {
    /// Authenticate with an MCP server via OAuth 2.1
    Login(Box<AuthLoginArgs>),
    /// List saved authentication profiles
    #[command(alias = "ls")]
    List,
    /// Inspect token expiration, scopes, and credential store backend
    Status {
        server: Option<String>,
        #[arg(long = "profile", default_value = "default")]
        profile: String,
    },
    /// Manage external credential provider plugins
    Provider {
        #[command(subcommand)]
        action: AuthProviderAction,
    },
    /// Remove a saved authentication profile and its credentials
    Logout {
        server: String,
        #[arg(long = "profile", default_value = "default")]
        profile: String,
    },
}

#[derive(Debug, Subcommand)]
pub enum AuthProviderAction {
    /// Register or update an external exec credential provider plugin
    Add(AuthProviderAddArgs),
    /// List configured external credential providers
    #[command(alias = "ls")]
    List,
    /// Show details for a single configured credential provider
    Show { name: String },
    /// Remove a configured external credential provider
    #[command(alias = "rm")]
    Remove { name: String },
}

#[derive(Debug, clap::Args)]
#[command(
    after_help = "JSON FIELDS\n  name, command, args, env, config, timeoutSecs, loginTimeoutSecs, createdAt, updatedAt"
)]
pub struct AuthProviderAddArgs {
    pub name: String,
    #[arg(long = "command")]
    pub command: String,
    #[arg(long = "arg")]
    pub args: Vec<String>,
    #[arg(long = "env")]
    pub env: Vec<String>,
    #[arg(long = "config-json")]
    pub config_json: Option<String>,
    #[arg(long = "get-timeout", default_value_t = 30)]
    pub timeout_secs: u64,
    #[arg(long = "login-timeout", default_value_t = 300)]
    pub login_timeout_secs: u64,
}

#[derive(Debug, Clone, Copy, ValueEnum, PartialEq, Eq)]
pub enum AuthGrant {
    #[value(name = "authorization-code")]
    AuthorizationCode,
    #[value(name = "client-credentials")]
    ClientCredentials,
    #[value(name = "bearer")]
    Bearer,
    #[value(name = "exec")]
    Exec,
}

#[derive(Debug, clap::Args)]
#[command(
    after_help = "JSON FIELDS\n  profile, serverUrl, issuer, grant, provider, account, scopes, expiresAt, storeBackend"
)]
pub struct AuthLoginArgs {
    pub server: String,
    #[arg(long = "profile", default_value = "default")]
    pub profile: String,
    #[arg(long = "grant", value_enum, default_value_t = AuthGrant::AuthorizationCode)]
    pub grant: AuthGrant,
    #[arg(long = "provider")]
    pub provider: Option<String>,
    #[arg(long = "token-stdin")]
    pub token_stdin: bool,
    #[arg(long = "scope")]
    pub scope: Option<String>,
    #[arg(long = "client-id", env = "TEA_MCP_CLIENT_ID")]
    pub client_id: Option<String>,
    #[arg(long = "client-secret-stdin")]
    pub client_secret_stdin: bool,
    #[arg(long = "client-key")]
    pub client_key: Option<PathBuf>,
    #[arg(long = "client-key-alg", default_value = "RS256")]
    pub client_key_alg: String,
    #[arg(long = "client-metadata-url")]
    pub client_metadata_url: Option<String>,
    #[arg(long = "client-name", default_value = "tea-mcp")]
    pub client_name: String,
    #[arg(long = "token-endpoint")]
    pub token_endpoint: Option<String>,
    #[arg(long = "callback-host", default_value = "127.0.0.1")]
    pub callback_host: String,
    #[arg(long = "callback-port")]
    pub callback_port: Option<u16>,
    #[arg(long = "progress-jsonl")]
    pub progress_jsonl: bool,
    #[arg(long = "redirect-url-stdin")]
    pub redirect_url_stdin: bool,
    #[arg(long = "no-open")]
    pub no_open: bool,
}

#[derive(Debug, Clone, Copy, ValueEnum, PartialEq, Eq)]
pub enum SchemaMode {
    Strict,
    Compatible,
    Ignore,
}

#[derive(Debug, Subcommand)]
pub enum ToolAction {
    /// List available tools
    #[command(alias = "ls")]
    List {
        #[arg(long = "full")]
        full: bool,
    },
    /// Get details and schema for a single tool
    Get {
        name: String,
        #[arg(long = "schema")]
        schema: Option<PathBuf>,
        #[arg(long = "schema-mode", value_enum, default_value_t = SchemaMode::Compatible)]
        schema_mode: SchemaMode,
    },
    /// Invoke an MCP tool (non-idempotent: disconnects fail without replay)
    #[command(after_help = "JSON FIELDS\n  content, structuredContent, isError, _meta")]
    Call {
        name: String,
        args: Vec<String>,
        #[arg(long = "input")]
        input: Option<String>,
        #[arg(long = "schema")]
        schema: Option<PathBuf>,
        #[arg(long = "schema-mode", value_enum, default_value_t = SchemaMode::Compatible)]
        schema_mode: SchemaMode,
    },
}

#[derive(Debug, Subcommand)]
pub enum ResourceAction {
    /// List static resources
    #[command(alias = "ls")]
    List,
    /// List resource URI templates
    Templates,
    /// Read a resource by URI
    Read {
        uri: String,
        #[arg(short = 'o', long = "output")]
        output: Option<PathBuf>,
        #[arg(long = "raw")]
        raw: bool,
    },
    /// Request argument completions for a resource URI template
    Complete {
        uri_template: String,
        args: Vec<String>,
    },
    /// Subscribe to resource updates and sync content to a local file
    Subscribe { uri: String, file: PathBuf },
    /// Unsubscribe from resource updates
    Unsubscribe { uri: String },
}

#[derive(Debug, Subcommand)]
pub enum PromptAction {
    /// List available prompts
    #[command(alias = "ls")]
    List,
    /// Render a prompt with arguments
    Get {
        name: String,
        args: Vec<String>,
        #[arg(long = "input")]
        input: Option<String>,
    },
    /// Request argument completions for a prompt
    Complete { name: String, args: Vec<String> },
}

#[derive(Debug, clap::Args)]
#[command(after_help = "JSON FIELDS\n  session, tools, instructions, resources, prompts")]
pub struct GrepArgs {
    pub pattern: String,
    #[arg(long = "tools")]
    pub tools: bool,
    #[arg(long = "instructions")]
    pub instructions: bool,
    #[arg(long = "resources")]
    pub resources: bool,
    #[arg(long = "prompts")]
    pub prompts: bool,
    #[arg(short = 'E', long = "regex")]
    pub regex: bool,
    #[arg(short = 'c', long = "case-sensitive")]
    pub case_sensitive: bool,
    #[arg(short = 'm', long = "max-results")]
    pub max_results: Option<usize>,
}

#[derive(Debug, Subcommand)]
pub enum RegistryAction {
    /// Register a named MCP Registry source
    Add(RegistryAddArgs),
    /// List configured MCP Registry sources
    #[command(alias = "ls")]
    List,
    /// Remove a configured MCP Registry source
    #[command(alias = "rm")]
    Remove { name: String },
    /// Search MCP servers across configured registries or a direct registry URL
    Search(RegistrySearchArgs),
    /// Show detailed metadata for a registry server
    Show(RegistryShowArgs),
}

#[derive(Debug, clap::Args)]
#[command(
    after_help = "JSON FIELDS\n  name, baseUrl, profile, credentialProvider, insecure, createdAt, updatedAt"
)]
pub struct RegistryAddArgs {
    pub name: String,
    pub url: String,
    #[arg(long = "profile")]
    pub profile: Option<String>,
    #[arg(long = "provider")]
    pub provider: Option<String>,
    #[arg(long = "insecure")]
    pub insecure: bool,
}

#[derive(Debug, clap::Args)]
#[command(after_help = "JSON FIELDS\n  servers, count, nextCursor, errors")]
pub struct RegistrySearchArgs {
    pub query: Option<String>,
    #[arg(long = "registry")]
    pub registry: Option<String>,
    #[arg(long = "profile")]
    pub profile: Option<String>,
    #[arg(long = "no-profile")]
    pub no_profile: bool,
    #[arg(long = "limit", default_value_t = 50)]
    pub limit: usize,
    #[arg(long = "cursor")]
    pub cursor: Option<String>,
    #[arg(long = "all-pages")]
    pub all_pages: bool,
}

#[derive(Debug, clap::Args)]
#[command(
    after_help = "JSON FIELDS\n  registry, name, title, description, readme, version, transport, connectUrl, connectRef, suggestedName, configurationRequired, configurationMessage, remotes, packages, websiteUrl, repository, _meta"
)]
pub struct RegistryShowArgs {
    pub server: String,
    #[arg(long = "registry")]
    pub registry: Option<String>,
    #[arg(long = "profile")]
    pub profile: Option<String>,
    #[arg(long = "no-profile")]
    pub no_profile: bool,
}

#[derive(Debug, clap::Args)]
#[command(
    after_help = "JSON FIELDS\n  dryRun, removedBridges, removedSessions, removedProfiles, removedLogs, removedRegistries, removedProviders"
)]
pub struct CleanArgs {
    #[arg(long = "sessions")]
    pub sessions: bool,
    #[arg(long = "auth")]
    pub auth: bool,
    #[arg(long = "logs")]
    pub logs: bool,
    #[arg(long = "registries")]
    pub registries: bool,
    #[arg(long = "providers")]
    pub providers: bool,
    #[arg(long = "all")]
    pub all: bool,
    #[arg(long = "dry-run")]
    pub dry_run: bool,
    #[arg(long = "yes")]
    pub yes: bool,
}
