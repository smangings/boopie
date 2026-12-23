//! Admin console and credential-injecting proxy, and `boopie run`.
//! See docs/commands.md.

use std::ffi::OsString;
use std::net::SocketAddr;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use aac_broker::admin_cli;
use aac_broker::agent_cli::{self, Format};
use aac_broker::client_config::ClientConfig;
use aac_broker::config_cli;
use aac_broker::console::{
    Console, OpenOpts, TrustConfig, bind_admin_socket, notifier, router, serve_admin_socket,
    serve_proxy,
};
use aac_broker::push::{NotifierSettings, Vars};
use aac_broker::run::{self, ChildEnv, RelayError};
use aac_broker::secret_store;
use aac_broker::{session_client, socket, update};
use ap_client::ProxyClient;
use boopie_console_server::server::routing::IntoMakeService;

#[path = "boopie/completions.rs"]
mod completions;

const USAGE: &str = "\
usage: boopie                 serve the console and proxy (socket from systemd, or BOOPIE_SOCKET)
       boopie completions bash|zsh|fish  print an offline shell completion script
       boopie audit-verify [DIR|-]  verify retained audit files or stdin
       boopie sessions create --service NAME [--service NAME ...] [--hours N]
       boopie connect
       boopie status [-o FORMAT]
       boopie services [NAME] [-o FORMAT]
       boopie check <METHOD> <URL> [-o FORMAT]
       boopie request --service NAME [--tool NAME] --for 30m --reason TEXT [-o FORMAT]
       boopie ssh-keys [-o FORMAT]
       boopie ssh-agent [--socket PATH] [-- command]
       boopie -Y sign ...
       boopie secrets [-o FORMAT]
       boopie secret read NAME
       boopie attach <claude|codex|generic> [--dry-run]
       boopie exec [--attached TARGET] [--git-host HOST] [--no-inherit-env] [--shell SH] -- <command> [args]
       boopie run [--enforce] [--secret [VAR=]NAME]... [--bundle NAME] [--no-inherit-env]
                  [--services NAME[,NAME...]] [--git-host HOST] [--shell SH] -- <command> [args]
       boopie run --bind-process [--services NAME[,NAME...]] [--no-inherit-env] -- <command> [args]
       boopie state export [--to FILE]
       boopie state import FILE [--dry-run] [--sha256 HEX]
       boopie seal-key | seal-pub | seal | reseal
       boopie admin [--socket PATH] [-o FORMAT] <command>   (see boopie admin --help)
       boopie update [--check] [--version VERSION] [--key FILE] [--from URL]
       boopie healthcheck     GET /healthz on BOOPIE_SOCKET (exit 0 on HTTP 200)
       boopie config check [--config PATH] [-o FORMAT]
       boopie config test [--config PATH] [--require-coverage] [-o FORMAT] CASES
       boopie --version

sessions create uses BOOPIE_MACHINE_KEY_FILE; connect asks an approver.
Both require BOOPIE_ISSUER_URL and write only to BOOPIE_SESSION_FILE.

Client options for status, services, check, request, secrets, secret read, exec and run:
  --profile NAME        select a profile in ~/.config/boopie/config.toml
  --identity-file PATH  use this private pairing file for relay requests
Give them before or after the command name, before --. Options override
BOOPIE_PROFILE and BOOPIE_IDENTITY_FILE. Environment overrides the profile.

status, services and check ask the proxy about this session: its state,
its services and their permissions, and what the policy would do with one
call. check sends nothing and asks nobody. They never print the session
token or a credential. FORMAT is json, table, tsv, or none: a table at a
terminal, JSON when piped.

request asks for an approval window on this session (1–120 whole minutes).
Name one tool if the service has tools. Keep secrets out of the reason:
arguments can appear in shell history and process listings.

secrets asks central boopie which secrets and bundles this identity may
request, with each one's permission (always or approval). It never shows a
value. It needs a relay URL and identity file, as run --secret does. secret read uses the same pairing. It needs a readable grant and fresh
approval, and writes the exact value to stdout with no added newline.

attach installs a local skill with BOOPIE_PROXY_URL and an optional public
BOOPIE_PROXY_CA_FILE path, never a session. --dry-run checks without writing.
exec --attached TARGET requires a matching session proxy and uses that CA.

exec starts the command with a session token and HTTP_PROXY / http_proxy
pointed at the proxy. Set BOOPIE_PROXY_CA_FILE to the public PEM bundle to
also set HTTPS_PROXY. It never fetches a secret, so the command holds no
service credential. run with an existing session uses the same proxy mode.
Without a session, set BOOPIE_MACHINE_KEY_FILE, BOOPIE_ISSUER_URL and
BOOPIE_PROXY_URL for a command-scoped run. --services selects the services
(default: the vault's run_services). Only the local proxy holds the token.
--enforce restricts that command and descendants to the local proxy on
supported Linux systems. Requires a new session; fails closed if unavailable.
It does not isolate files, processes or all IPC.

--bind-process cannot be combined with --enforce.
It starts a fresh Linux session with BOOPIE_MACHINE_KEY_FILE and
BOOPIE_RUN_SOCKET instead. Only the direct child can open BOOPIE_PROXY_SOCKET.
Set BOOPIE_RUN_UID to the console's numeric UID if different from your own.

--secret NAME asks central boopie for that value, set as variable NAME on
the command. --secret VAR=NAME sets it as VAR instead. --bundle NAME asks for
a bundle from this identity's grants: one approval covers all of it. The
values are not written to disk.

--git-host HOST rewrites Git SSH remotes for one lowercase DNS name to
HTTPS and sets a placeholder GH_TOKEN for gh. Requires a proxy, session
and BOOPIE_PROXY_CA_FILE. Enable HTTPS interception on the console.
--no-inherit-env gives the command only PATH and the variables boopie sets.
--shell SH runs the one string after -- as SH -c STRING. The approval is
bound to that full command.

Use a profile's proxy and session together, or set BOOPIE_PROXY_URL with
BOOPIE_SESSION_FILE or BOOPIE_SESSION. An environment session cannot use a
profile's proxy URL. run and exec set BOOPIE_PROXY_URL and BOOPIE_SESSION
on the command when reusing an existing session.

admin runs the console's operator commands (sessions, services, grants,
approvals, windows, reload) over BOOPIE_ADMIN_SOCKET, for root and the user
the console runs as.

seal-key prints a new unseal key (private on stdout, public on stderr).
seal-pub prints the public key of the private key on stdin.
seal --to PUBLIC NAME seals the value on stdin as NAME.sealed, on stdout.
reseal --to PUBLIC NAME opens NAME.sealed on stdin with seal_key in
CREDENTIALS_DIRECTORY and seals it again for PUBLIC. A value comes only
from stdin, and none of these sealing commands prints one.

update replaces this binary, and the aac-broker beside it, with the latest
signed release, or VERSION. SHA256SUMS must carry a valid signature from the
release key built in (or --key FILE), and each binary must match it, before
anything is replaced. --check only reports whether a newer release exists.

config check validates the trust file alone and lists its services.
config test also runs each call in the CASES file through the policy the
proxy uses, and compares the outcome with the one the case expects. PATH
defaults to BOOPIE_CONFIG. Neither reads a credential, asks the secret
store, or needs a running boopie. --require-coverage fails if any service,
tool or rule is untested.

exit codes: 0 ok, 1 error (for config, a file that cannot be read or is
not valid), 2 usage or session needed, 3 not found, 4 a config test case
failed or required coverage missing, 5 denied. exec and run exit with the
command's own code.
";

fn main() -> ExitCode {
    let mut args = std::env::args_os();
    if args
        .next()
        .is_some_and(|arg| Path::new(&arg).ends_with("git-remote-https"))
    {
        return run::git_remote_https();
    }
    let Some(first) = args.next() else {
        return serve();
    };
    match first.to_str() {
        Some("--internal-network-launcher") => run::network_launcher(),
        Some("--version") => {
            if args.next().is_some() {
                eprintln!("{USAGE}");
                return ExitCode::from(2);
            }
            println!("boopie {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Some("--help" | "-h" | "help") => {
            print!("{USAGE}");
            ExitCode::SUCCESS
        }
        Some("completions") => completions::command(args),
        Some("state") => {
            let words: Vec<_> = args.collect();
            let Some(args) = words
                .iter()
                .map(|word| word.to_str())
                .collect::<Option<Vec<_>>>()
            else {
                eprintln!("boopie: arguments must be UTF-8");
                return ExitCode::from(2);
            };
            aac_broker::state_backup::Role::Console.command(&args)
        }
        Some(name) if aac_broker::sealed::is_command(name) => {
            let name = name.to_owned();
            let mut words = Vec::new();
            for arg in args {
                let Some(word) = arg.to_str() else {
                    eprintln!("boopie: arguments must be UTF-8");
                    return ExitCode::from(2);
                };
                words.push(word.to_owned());
            }
            ExitCode::from(aac_broker::sealed::command("boopie", &name, &words))
        }
        Some("ssh-agent") => ssh_client_cmd(args.collect(), false),
        Some("-Y") => ssh_client_cmd(
            std::iter::once(OsString::from("-Y")).chain(args).collect(),
            true,
        ),
        Some("admin") => admin_cmd(args),
        Some("attach") => run::attach::command(args),
        Some(name @ ("sessions" | "connect")) => {
            let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                eprintln!("boopie: cannot start session client");
                return ExitCode::FAILURE;
            };
            match runtime.block_on(session_client::command(name, args)) {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => session_error(err),
            }
        }
        Some("audit-verify") => aac_broker::audit::verify_command(args),
        Some(arg) if is_client(arg) || client_option(arg).is_some() => {
            client_cmd(std::iter::once(first).chain(args))
        }
        Some("update") => update_cmd(args),
        Some("healthcheck") => {
            if args.next().is_some() {
                eprintln!("{USAGE}");
                return ExitCode::from(2);
            }
            healthcheck()
        }
        Some("config") => config_cmd(args),
        _ => {
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
    }
}

/// `boopie admin`: operator requests over the admin socket.
fn admin_cmd(args: impl Iterator<Item = OsString>) -> ExitCode {
    let mut words = Vec::new();
    for arg in args {
        let Some(word) = arg.to_str() else {
            eprintln!("boopie: arguments must be UTF-8");
            return ExitCode::from(agent_cli::exit::USAGE);
        };
        if word == "--help" || word == "-h" {
            print!("{}", admin_cli::USAGE);
            return ExitCode::SUCCESS;
        }
        words.push(word.to_owned());
    }
    let parsed = match admin_cli::parse_args(&words) {
        Ok(parsed) => parsed,
        Err(err) => {
            eprintln!("boopie: {err}\n\n{}", admin_cli::USAGE);
            return ExitCode::from(agent_cli::exit::USAGE);
        }
    };
    let socket = match admin_cli::socket_path(&parsed) {
        Ok(socket) => socket,
        Err(err) => {
            eprintln!("boopie: {err}");
            return ExitCode::from(agent_cli::exit::USAGE);
        }
    };
    let format = parsed.format.unwrap_or_else(Format::default_for_stdout);
    let ran = admin_cli::run(Path::new(&socket), &parsed.request, format);
    ExitCode::from(agent_cli::emit(&ran))
}

fn is_client(name: &str) -> bool {
    matches!(
        name,
        "run" | "exec" | "secrets" | "secret" | "status" | "services" | "check" | "request"
            | "ssh-keys"
    )
}

fn client_option(arg: &str) -> Option<(&str, Option<&str>)> {
    let (key, value) = arg
        .split_once('=')
        .map_or((arg, None), |(k, v)| (k, Some(v)));
    matches!(key, "--profile" | "--identity-file").then_some((key, value))
}

fn client_cmd(mut args: impl Iterator<Item = OsString>) -> ExitCode {
    let mut profile = None;
    let mut identity = None;
    let mut words = Vec::new();
    while let Some(arg) = args.next() {
        if arg == "--" {
            words.push(arg);
            words.extend(args);
            break;
        }
        if arg == "--help" || arg == "-h" {
            print!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        let Some((key, inline)) = arg.to_str().and_then(client_option) else {
            words.push(arg);
            continue;
        };
        let slot = if key == "--profile" {
            &mut profile
        } else {
            &mut identity
        };
        let value = inline
            .map(String::from)
            .or_else(|| args.next().and_then(|s| s.into_string().ok()));
        if slot.is_some()
            || value
                .as_ref()
                .is_none_or(|s| s.is_empty() || s.starts_with('-'))
        {
            eprintln!("boopie: give {key} once with a value");
            return ExitCode::from(agent_cli::exit::USAGE);
        }
        *slot = value;
    }
    let mut words = words.into_iter();
    let command = words.next();
    let Some(name) = command
        .as_deref()
        .and_then(|s| s.to_str())
        .filter(|s| is_client(s))
    else {
        eprintln!("{USAGE}");
        return ExitCode::from(agent_cli::exit::USAGE);
    };
    let profile = match ClientConfig::load(profile, identity) {
        Ok(profile) => profile,
        Err(err) => {
            eprintln!("boopie: {err}");
            return ExitCode::FAILURE;
        }
    };
    if name == "secret" {
        return secret_cmd(words, &profile);
    }
    if matches!(name, "run" | "exec") {
        return run_cmd(words.collect(), name == "run", &profile);
    }
    let Ok(words) = words
        .map(OsString::into_string)
        .collect::<Result<Vec<_>, _>>()
    else {
        eprintln!("boopie: arguments must be UTF-8");
        return ExitCode::from(agent_cli::exit::USAGE);
    };
    if name == "secrets" {
        return secrets_cmd(&words, &profile);
    }
    let parsed = match agent_cli::parse_args(name, &words) {
        Ok(parsed) => parsed,
        Err(err) => {
            eprintln!("boopie: {err}\n\n{USAGE}");
            return ExitCode::from(agent_cli::exit::USAGE);
        }
    };
    let format = parsed.format.unwrap_or_else(Format::default_for_stdout);
    let env = match profile.agent() {
        Ok(env) => env,
        Err(err) => {
            eprintln!("boopie: {err}");
            return ExitCode::from(agent_cli::exit::USAGE);
        }
    };
    let ran = agent_cli::run_command(&env, &parsed.command, format);
    ExitCode::from(agent_cli::emit(&ran))
}

fn config_cmd(args: impl Iterator<Item = OsString>) -> ExitCode {
    let mut words = Vec::new();
    for arg in args {
        let Some(word) = arg.to_str() else {
            eprintln!("boopie: arguments must be UTF-8");
            return ExitCode::from(config_cli::exit::USAGE);
        };
        if word == "--help" || word == "-h" {
            print!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        words.push(word.to_owned());
    }
    let parsed = match config_cli::parse_args(&words) {
        Ok(parsed) => parsed,
        Err(err) => {
            eprintln!("boopie: {err}\n\n{USAGE}");
            return ExitCode::from(config_cli::exit::USAGE);
        }
    };
    let format = parsed.format.unwrap_or_else(Format::default_for_stdout);
    let env_config = std::env::var(config_cli::CONFIG_VAR)
        .ok()
        .filter(|path| !path.is_empty());
    let ran = config_cli::run_command(&parsed, env_config, format);
    ExitCode::from(agent_cli::emit(&ran))
}

fn ssh_client_cmd(args: Vec<OsString>, git: bool) -> ExitCode {
    let profile = match ClientConfig::load(None, None) {
        Ok(profile) => profile,
        Err(err) => {
            eprintln!("boopie: {err}");
            return ExitCode::FAILURE;
        }
    };
    let env = match profile.agent() {
        Ok(env) => env,
        Err(err) => {
            eprintln!("boopie: {err}");
            return ExitCode::from(agent_cli::exit::USAGE);
        }
    };
    if git {
        ExitCode::from(aac_broker::git_sign::main(&args, &env))
    } else {
        ExitCode::from(aac_broker::ssh_agent::main(&args, &env))
    }
}

fn update_cmd(args: impl Iterator<Item = OsString>) -> ExitCode {
    let mut words = Vec::new();
    for arg in args {
        let Some(word) = arg.to_str() else {
            eprintln!("boopie: arguments must be UTF-8");
            return ExitCode::from(update::exit::USAGE);
        };
        if word == "--help" || word == "-h" {
            print!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        words.push(word.to_owned());
    }
    let opts = match update::parse_args(&words) {
        Ok(opts) => opts,
        Err(err) => {
            eprintln!("boopie update: {err}");
            return ExitCode::from(update::exit::USAGE);
        }
    };
    let Some(target) = update::this_target() else {
        eprintln!(
            "boopie update: releases are published for x86_64 and aarch64 Linux (glibc) and macOS only"
        );
        return ExitCode::from(update::exit::USAGE);
    };
    let installed = match semver::Version::parse(env!("CARGO_PKG_VERSION")) {
        Ok(version) => version,
        Err(_) => {
            eprintln!("boopie update: this build's version is not a release version");
            return ExitCode::from(update::exit::ERROR);
        }
    };
    let key = match update::release_key(opts.key.as_deref()) {
        Ok(key) => key,
        Err(failure) => {
            eprintln!("boopie update: {}", failure.message);
            return ExitCode::from(failure.code);
        }
    };
    let exe = match std::env::current_exe() {
        Ok(exe) => exe,
        Err(err) => {
            eprintln!("boopie update: cannot find this binary ({})", err.kind());
            return ExitCode::from(update::exit::ERROR);
        }
    };
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(err) => {
            eprintln!("boopie update: cannot start the runtime ({})", err.kind());
            return ExitCode::from(update::exit::ERROR);
        }
    };
    match runtime.block_on(update::run(&opts, &key, &exe, &installed, target)) {
        Ok(report) => {
            for line in &report.lines {
                println!("{line}");
            }
            if !report.replaced.is_empty() {
                eprintln!(
                    "boopie update: restart running boopie and aac-broker services to use it"
                );
            }
            ExitCode::SUCCESS
        }
        Err(failure) => {
            eprintln!("boopie update: {}", failure.message);
            ExitCode::from(failure.code)
        }
    }
}

/// `GET /healthz` on the admin socket, for a container probe.
fn healthcheck() -> ExitCode {
    let path = match std::env::var(SOCKET_VAR) {
        Ok(path) if !path.is_empty() => path,
        _ => {
            eprintln!("boopie: {SOCKET_VAR} is not set");
            return ExitCode::from(2);
        }
    };
    match socket::check_health_for(SOCKET_VAR, &path) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("boopie: {err}");
            ExitCode::FAILURE
        }
    }
}

fn secret_cmd(mut args: impl Iterator<Item = OsString>, profile: &ClientConfig) -> ExitCode {
    let verb = args.next();
    let name = args.next();
    let verb = verb.as_deref().and_then(|s| s.to_str());
    let name = name.as_deref().and_then(|s| s.to_str());
    if matches!(verb, Some("--help" | "-h"))
        || (verb == Some("read") && matches!(name, Some("--help" | "-h")))
    {
        print!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    let Some(name) = name.filter(|s| {
        verb == Some("read") && aac_broker::identities::valid_env_name(s) && args.next().is_none()
    }) else {
        eprintln!("usage: boopie secret read NAME");
        return ExitCode::from(agent_cli::exit::USAGE);
    };
    let Relay {
        pairing,
        proxy,
        runtime,
    } = match Relay::from_profile(profile) {
        Ok(relay) => relay,
        Err((code, err)) => {
            eprintln!("boopie: {err}");
            return ExitCode::from(code);
        }
    };
    match runtime.block_on(run::read_secret(
        proxy,
        &pairing,
        name,
        &mut std::io::stdout().lock(),
    )) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("boopie: {}", err.message());
            ExitCode::from(relay_exit(&err))
        }
    }
}

/// `boopie secrets`: what this identity may ask central boopie for.
fn secrets_cmd(words: &[String], profile: &ClientConfig) -> ExitCode {
    let format = match agent_cli::parse_output_only("secrets", words) {
        Ok(format) => format.unwrap_or_else(Format::default_for_stdout),
        Err(err) => {
            eprintln!("boopie: {err}\n\n{USAGE}");
            return ExitCode::from(agent_cli::exit::USAGE);
        }
    };
    let relay = match Relay::from_profile(profile) {
        Ok(relay) => relay,
        Err((code, err)) => {
            eprintln!("boopie: {err}");
            return ExitCode::from(code);
        }
    };
    let Relay {
        pairing,
        proxy,
        runtime,
    } = relay;
    match runtime.block_on(run::list_secrets(proxy, &pairing)) {
        Ok(listing) => {
            print!("{}", agent_cli::render_listing(&listing, format));
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("boopie: {}", err.message());
            ExitCode::from(relay_exit(&err))
        }
    }
}

fn relay_exit(err: &RelayError) -> u8 {
    match err {
        RelayError::Denied => agent_cli::exit::DENIED,
        RelayError::Failed(_) => agent_cli::exit::ERROR,
    }
}

/// What a request to central boopie needs: the identity credential, the
/// relay, and a runtime to wait on it.
struct Relay {
    pairing: run::Pairing,
    proxy: Box<dyn ProxyClient>,
    runtime: tokio::runtime::Runtime,
}

impl Relay {
    fn from_profile(profile: &ClientConfig) -> Result<Self, (u8, String)> {
        let (path, url) = profile.relay().map_err(|e| (agent_cli::exit::USAGE, e))?;
        let pairing = run::read_pairing(&path).map_err(|e| (agent_cli::exit::ERROR, e))?;
        let proxy = ap_client::DefaultProxyClient::from_url(url);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|err| {
                (
                    agent_cli::exit::ERROR,
                    format!("cannot start the runtime ({})", err.kind()),
                )
            })?;
        Ok(Self {
            pairing,
            proxy: Box::new(proxy),
            runtime,
        })
    }
}

fn session_error(err: session_client::Error) -> ExitCode {
    use session_client::Error;
    let (code, message) = match err {
        Error::Denied => (5, "session denied or expired"),
        Error::Usage(message) => (2, message),
        Error::Failed(message) | Error::Temporary(message) => (1, message),
    };
    eprintln!("boopie: {message}");
    ExitCode::from(code)
}

fn run_cmd(args: Vec<OsString>, allow_secrets: bool, profile: &ClientConfig) -> ExitCode {
    let parsed = match run::parse_run_args(&args, allow_secrets) {
        Ok(parsed) => parsed,
        Err(err) => {
            eprintln!("boopie: {err}\n\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    let argv = &parsed.argv;
    let digest = match run::command_line_digest(argv) {
        Ok(digest) => digest,
        Err(err) => {
            eprintln!("boopie: {err}");
            return ExitCode::from(2);
        }
    };

    let env = match profile.agent() {
        Ok(env) => env,
        Err(err) => {
            eprintln!("boopie: {err}");
            return ExitCode::from(agent_cli::exit::USAGE);
        }
    };
    let mut child = ChildEnv {
        profile: profile.name.clone(),
        proxy: None,
        session: None,
        secrets: Vec::new(),
        inherit_env: parsed.inherit_env,
    };
    #[cfg(target_os = "linux")]
    if parsed.bind_process {
        if env.session_file.is_some()
            || env.session.is_some()
            || std::env::var_os(run::session_file_var()).is_some()
            || std::env::var_os(agent_cli::SESSION_VAR).is_some()
        {
            return session_error(aac_broker::session_client::Error::Usage(
                "--bind-process requires no existing session",
            ));
        }
        return run::run_bound(parsed, &child).unwrap_or_else(session_error);
    }
    match (&env.proxy_url, agent_cli::read_token(&env)) {
        (Some(url), Ok(session)) if session.is_some() || allow_secrets => {
            if session.is_some() && parsed.services.is_some() {
                eprintln!("boopie: --services cannot narrow an existing session");
                return ExitCode::from(2);
            }
            // An environment machine key must not mint for a profile-selected
            // destination. Empty session variables are not a request to mint.
            if session.is_none()
                && (std::env::var(run::proxy_url_var()).as_ref() != Ok(url)
                    || std::env::var_os(run::session_file_var()).is_some()
                    || std::env::var_os(agent_cli::SESSION_VAR).is_some())
            {
                eprintln!(
                    "boopie: set BOOPIE_PROXY_URL and unset both session variables for a new run"
                );
                return ExitCode::from(2);
            }
            if let Err(err) = run::check_proxy_url(url) {
                eprintln!("boopie: {err}");
                return ExitCode::from(2);
            }
            child.proxy = Some(url.clone());
            child.session = session;
        }
        (Some(_), Err(err)) => {
            eprintln!("boopie: {err}");
            return ExitCode::from(2);
        }
        (None, _) if parsed.services.is_some() => {
            eprintln!("boopie: --services requires BOOPIE_PROXY_URL and no existing session");
            return ExitCode::from(2);
        }
        (None, _) if parsed.allows_secret_only() && env.session_file.is_none() => {}
        _ => {
            eprintln!(
                "boopie: set {} and {} (or {})",
                run::proxy_url_var(),
                run::session_file_var(),
                agent_cli::SESSION_VAR
            );
            return ExitCode::from(2);
        }
    }

    let temporary = child.proxy.is_some() && child.session.is_none();
    let prepared = match run::prepare_child(&parsed, &child) {
        Ok(prepared) => prepared,
        Err(err) => {
            eprintln!("boopie: {err}");
            return ExitCode::from(2);
        }
    };
    if let Some(release) = &parsed.release {
        if temporary && let Err(err) = run::preflight_temporary(release) {
            return session_error(err);
        }
        let Relay {
            pairing,
            proxy,
            runtime,
        } = match Relay::from_profile(profile) {
            Ok(relay) => relay,
            Err((code, err)) => {
                eprintln!("boopie: {err}");
                return ExitCode::from(code);
            }
        };
        let values =
            match runtime.block_on(run::fetch_secrets(proxy, &pairing, release, &digest, argv)) {
                Ok(values) => values,
                Err(err) => {
                    eprintln!("boopie: {}", err.message());
                    return ExitCode::from(relay_exit(&err));
                }
            };
        drop(pairing);
        child.secrets = values;
    }
    if temporary {
        return run::run_temporary(prepared, &child, parsed.services).unwrap_or_else(session_error);
    }
    prepared.run(&child.secrets)
}

fn serve() -> ExitCode {
    let listener = match take_socket() {
        Ok(listener) => listener,
        Err(err) => {
            eprintln!("boopie: {err}");
            return ExitCode::FAILURE;
        }
    };
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(err) => {
            eprintln!("boopie: cannot start the runtime ({})", err.kind());
            return ExitCode::FAILURE;
        }
    };
    match runtime.block_on(run(listener)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("boopie: {err}");
            ExitCode::FAILURE
        }
    }
}

/// The admin socket to bind when no supervisor passes one in, and its mode.
const SOCKET_VAR: &str = "BOOPIE_SOCKET";
const SOCKET_MODE_VAR: &str = "BOOPIE_SOCKET_MODE";

/// The socket from systemd, or else the unix socket `BOOPIE_SOCKET` names.
/// Never a TCP port.
fn take_socket() -> Result<UnixListener, String> {
    let mut fds = listenfd::ListenFd::from_env();
    match fds.len() {
        0 => return bind_socket(),
        1 => {}
        n => {
            return Err(format!(
                "expected one socket from systemd (LISTEN_FDS), got {n}"
            ));
        }
    }
    let listener = match fds.take_unix_listener(0) {
        Ok(Some(listener)) => listener,
        Ok(None) => return Err("no socket from systemd".into()),
        Err(err) => {
            return Err(format!(
                "the socket from systemd is not a unix stream socket ({})",
                err.kind()
            ));
        }
    };
    listener
        .set_nonblocking(true)
        .map_err(|err| format!("cannot use the socket ({})", err.kind()))?;
    Ok(listener)
}

fn bind_socket() -> Result<UnixListener, String> {
    let path = std::env::var(SOCKET_VAR).map_err(|_| {
        format!(
            "no socket from systemd (LISTEN_FDS) and {SOCKET_VAR} is not set; boopie never opens a TCP admin port"
        )
    })?;
    let mode = socket::parse_mode_for(
        SOCKET_MODE_VAR,
        std::env::var(SOCKET_MODE_VAR).ok().as_deref(),
    )?;
    let listener = socket::bind_socket_for(SOCKET_VAR, SOCKET_MODE_VAR, &path, mode)?;
    listener
        .set_nonblocking(true)
        .map_err(|err| format!("cannot use the socket ({})", err.kind()))?;
    eprintln!("boopie: listening on {path}");
    Ok(listener)
}

fn env_required(name: &str) -> Result<String, String> {
    match std::env::var(name) {
        Ok(value) if !value.is_empty() => Ok(value),
        _ => Err(format!("{name} is not set")),
    }
}

fn env_dir(name: &str) -> Result<PathBuf, String> {
    let value = env_required(name)?;
    if value.contains(':') {
        return Err(format!("{name} must name exactly one directory"));
    }
    let path = PathBuf::from(value);
    if !path.is_dir() {
        return Err(format!("{name} is not a directory"));
    }
    Ok(path)
}

fn check_bind(value: &str) -> Result<SocketAddr, String> {
    let addr: SocketAddr = value.parse().map_err(|_| {
        "BOOPIE_PROXY_BIND must be ip:port, for example 127.0.0.1:10255".to_string()
    })?;
    if addr.ip().is_unspecified() {
        return Err("BOOPIE_PROXY_BIND must be a specific address, not 0.0.0.0 or ::".into());
    }
    Ok(addr)
}

async fn run(listener: UnixListener) -> Result<(), String> {
    let origin = env_required("BOOPIE_ORIGIN")?;
    let bind = check_bind(&env_required("BOOPIE_PROXY_BIND")?)?;
    let config_path = PathBuf::from(env_required("BOOPIE_CONFIG")?);
    let state = env_dir("STATE_DIRECTORY")?;
    let creds = env_dir("CREDENTIALS_DIRECTORY")?;
    let config = TrustConfig::load(&config_path)?;
    let issuer = aac_broker::console::Issuer::from_env().await?;
    let run_socket = std::env::var_os("BOOPIE_RUN_SOCKET");
    #[cfg(not(target_os = "linux"))]
    if run_socket.is_some() {
        return Err("BOOPIE_RUN_SOCKET requires Linux".into());
    }
    #[cfg(target_os = "linux")]
    let process_issuer = run_socket
        .map(|path| aac_broker::console::ProcessIssuer::bind(std::path::Path::new(&path)))
        .transpose()?;
    let metrics = aac_broker::metrics::Endpoint::from_env("BOOPIE_METRICS_BIND", &creds).await?;
    let mut opts = OpenOpts::new(origin, bind.to_string());
    opts.config_path = Some(config_path.clone());
    opts.secret_writer_dir = std::env::var_os("BOOPIE_SECRET_WRITER_DIR").map(Into::into);
    opts.control_directory = std::env::var_os("BOOPIE_CONTROL_DIRECTORY").map(Into::into);
    opts.metrics_bind = metrics.address();
    opts.audit_sinks = aac_broker::audit::Sinks::console(&creds)?;
    let notifiers =
        NotifierSettings::from_lookup(&Vars::CONSOLE, false, |k| std::env::var(k).ok())?;
    opts.schedule = aac_broker::schedule::Schedule::from_env(
        "BOOPIE_APPROVAL_SCHEDULE",
        &Vars::CONSOLE,
        &notifiers,
        opts.approval_wait,
        |backup| notifier(&creds, backup)?.ok_or_else(|| "missing backup notifier".into()),
    )?;
    opts.notifier = notifier(&creds, &notifiers)?;
    let notifier_names = if notifiers.is_empty() {
        "(none)".to_string()
    } else {
        notifiers.names().join(", ")
    };
    if config.uses_secret_store() {
        opts.secret_store = Some(secret_store::console(&creds)?);
    }
    let operator = match std::env::var(aac_broker::admin_api::SOCKET_VAR) {
        Ok(path) if !path.is_empty() => Some((bind_admin_socket(&path)?, path)),
        _ => None,
    };
    opts.break_glass = match std::env::var("BOOPIE_BREAK_GLASS").as_deref() {
        Err(std::env::VarError::NotPresent) | Ok("0") => false,
        Ok("1") if operator.is_some() => true,
        Ok("1") => return Err("BOOPIE_BREAK_GLASS requires BOOPIE_ADMIN_SOCKET".into()),
        _ => return Err("BOOPIE_BREAK_GLASS must be 0 or 1".into()),
    };
    let console = Console::open(config, &state, &creds, opts)?;
    let vaults = console.vaults();
    let listed = if vaults.is_empty() {
        "(none)".to_string()
    } else {
        vaults
            .iter()
            .map(|vault| vault.name.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    };
    eprintln!(
        "boopie {} started: origin {}, proxy {bind}, vaults {listed}, notifiers {notifier_names}, metrics {:?}",
        env!("CARGO_PKG_VERSION"),
        console.origin(),
        metrics.address(),
    );

    let listener = tokio::net::UnixListener::from_std(listener)
        .map_err(|err| format!("cannot use the socket ({})", err.kind()))?;
    let admin = router(std::sync::Arc::clone(&console));
    let mut web_task = tokio::spawn(async move {
        boopie_console_server::serve(listener, IntoMakeService::new(admin))
            .configure_hyper(|builder| builder.http1_only())
            .await
    });

    let proxy_listener = tokio::net::TcpListener::bind(bind)
        .await
        .map_err(|err| format!("cannot bind the proxy on {bind} ({})", err.kind()))?;
    let proxy_console = std::sync::Arc::clone(&console);
    let mut proxy_task =
        tokio::spawn(async move { serve_proxy(proxy_console, proxy_listener).await });

    if let Some((listener, path)) = operator {
        let listener = tokio::net::UnixListener::from_std(listener)
            .map_err(|err| format!("cannot use the operator socket ({})", err.kind()))?;
        let operator_console = std::sync::Arc::clone(&console);
        tokio::spawn(async move { serve_admin_socket(operator_console, listener).await });
        eprintln!("boopie: operator socket {path}");
    }

    // SIGHUP reloads the trust config. A bad file keeps the old one.
    let mut hup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
        .map_err(|err| format!("cannot watch SIGHUP ({})", err.kind()))?;
    let reloader = std::sync::Arc::clone(&console);
    tokio::spawn(async move {
        while hup.recv().await.is_some() {
            let console = std::sync::Arc::clone(&reloader);
            let _ = tokio::task::spawn_blocking(move || console.reload("SIGHUP")).await;
        }
    });

    let keeper = std::sync::Arc::clone(&console);
    let mut keeper_task = tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(15));
        let mut prompts = tokio::time::interval(Duration::from_secs(1));
        prompts.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = tick.tick() => {
                    keeper.reconcile_pause().await;
                    keeper.housekeeping();
                }
                _ = prompts.tick() => keeper.schedule_tick(),
            }
        }
    });

    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .map_err(|err| format!("cannot watch SIGTERM ({})", err.kind()))?;
    let metrics_console = console.clone();
    let local_runs = async {
        #[cfg(target_os = "linux")]
        if let Some(issuer) = process_issuer {
            return issuer.serve(console.clone()).await;
        }
        std::future::pending::<()>().await
    };
    let result = tokio::select! {
        _ = local_runs => Err("process issuer stopped".to_string()),
        _ = issuer.serve(console.clone()) => Err("session issuer stopped".to_string()),
        _ = metrics.serve(move |refused| metrics_console.render_metrics(refused)) => Err("metrics stopped".to_string()),
        web = &mut web_task => match web {
            Ok(Ok(())) => Err("admin server stopped".to_string()),
            Ok(Err(err)) => Err(format!("admin server failed ({})", err.kind())),
            Err(_) => Err("admin server task failed".to_string()),
        },
        _ = &mut proxy_task => Err("proxy stopped".to_string()),
        _ = &mut keeper_task => Err("housekeeping task stopped".to_string()),
        _ = term.recv() => Ok(()),
        _ = tokio::signal::ctrl_c() => Ok(()),
    };
    eprintln!("boopie stopping");
    result
}
