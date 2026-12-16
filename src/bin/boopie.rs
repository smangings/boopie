//! Admin console and credential-injecting proxy, and `boopie run`.
//! See the README.

use std::ffi::OsString;
use std::net::SocketAddr;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use aac_broker::bws::{BwsSource, SecretSource};
use aac_broker::console::{Console, OpenOpts, TrustConfig, ntfy_notifier, router, serve_proxy};
use aac_broker::identities::valid_env_name;
use aac_broker::run::{self, ChildEnv};
use ap_client::ProxyClient;
use boopie_console_server::server::routing::IntoMakeService;

const USAGE: &str = "\
usage: boopie                 serve the console and proxy (started by systemd)
       boopie run [--secret NAME]... -- <command> [args]
       boopie --version

run with no --secret starts the command with a session token and
HTTP_PROXY / http_proxy pointed at the proxy. The command does not receive
service credentials.

--secret NAME asks central boopie for that one value. NAME is the environment
variable set on the command. The value is not written to disk.
";

fn main() -> ExitCode {
    let mut args = std::env::args_os();
    let _argv0 = args.next();
    let Some(first) = args.next() else {
        return serve();
    };
    match first.to_str() {
        Some("--version") => {
            if args.next().is_some() {
                eprintln!("{USAGE}");
                return ExitCode::from(2);
            }
            println!("boopie {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Some("run") => run_cmd(args),
        _ => {
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
    }
}

fn run_cmd(args: impl Iterator<Item = OsString>) -> ExitCode {
    let args: Vec<OsString> = args.collect();
    let mut names = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let Some(flag) = args[i].to_str() else {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        };
        if flag == "--" {
            i += 1;
            break;
        }
        if flag == "--secret" {
            i += 1;
            let Some(name) = args.get(i).and_then(|s| s.to_str()) else {
                eprintln!("{USAGE}");
                return ExitCode::from(2);
            };
            if !valid_env_name(name) || names.iter().any(|n: &String| n == name) {
                eprintln!("boopie: --secret needs a distinct environment variable name");
                return ExitCode::from(2);
            }
            names.push(name.to_owned());
            i += 1;
            continue;
        }
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    }
    let saw_dd = args[..i].last().is_some_and(|a| a == "--");
    if !saw_dd || i >= args.len() {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    }
    let argv = &args[i..];
    let digest = match run::command_line_digest(argv) {
        Ok(digest) => digest,
        Err(err) => {
            eprintln!("boopie: {err}");
            return ExitCode::from(2);
        }
    };

    let mut child = ChildEnv {
        proxy: None,
        session: None,
        secrets: Vec::new(),
    };
    let proxy_url = std::env::var(run::proxy_url_var())
        .ok()
        .filter(|s| !s.is_empty());
    let session_path = std::env::var(run::session_file_var())
        .ok()
        .filter(|s| !s.is_empty());
    match (&proxy_url, &session_path) {
        (Some(url), Some(path)) => {
            if let Err(err) = run::check_proxy_url(url) {
                eprintln!("boopie: {err}");
                return ExitCode::from(2);
            }
            let session = match run::read_session(Path::new(path)) {
                Ok(session) => session,
                Err(err) => {
                    eprintln!("boopie: {err}");
                    return ExitCode::FAILURE;
                }
            };
            child.proxy = Some(url.clone());
            child.session = Some(session);
        }
        (None, None) if !names.is_empty() => {}
        _ => {
            eprintln!(
                "boopie: set {} and {}",
                run::proxy_url_var(),
                run::session_file_var()
            );
            return ExitCode::from(2);
        }
    }

    if !names.is_empty() {
        let path = match std::env::var(run::identity_file_var()) {
            Ok(path) if !path.is_empty() => path,
            _ => {
                eprintln!("boopie: {} is not set", run::identity_file_var());
                return ExitCode::from(2);
            }
        };
        let pairing = match run::read_pairing(Path::new(&path)) {
            Ok(pairing) => pairing,
            Err(err) => {
                eprintln!("boopie: {err}");
                return ExitCode::FAILURE;
            }
        };
        let proxy = match run::proxy_from_env() {
            Ok(proxy) => proxy,
            Err(err) => {
                eprintln!("boopie: {err}");
                return ExitCode::from(2);
            }
        };
        let runtime = match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            Ok(runtime) => runtime,
            Err(err) => {
                eprintln!("boopie: cannot start the runtime ({})", err.kind());
                return ExitCode::FAILURE;
            }
        };
        let proxy: Box<dyn ProxyClient> = Box::new(proxy);
        let line = aac_broker::secret_protocol::command_line(argv);
        let values =
            match runtime.block_on(run::fetch_secrets(proxy, &pairing, &names, &digest, &line)) {
                Ok(values) => values,
                Err(err) => {
                    eprintln!("boopie: {err}");
                    return ExitCode::FAILURE;
                }
            };
        drop(pairing);
        child.secrets = values;
    }
    run::run_child(argv, &child)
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

fn take_socket() -> Result<UnixListener, String> {
    let mut fds = listenfd::ListenFd::from_env();
    if fds.len() != 1 {
        return Err(format!(
            "expected exactly one socket from systemd (LISTEN_FDS), got {}; boopie never opens its own admin socket",
            fds.len()
        ));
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

/// The current secret store, Bitwarden Secrets Manager: `bws_token` in the
/// credentials directory, and `BOOPIE_BWS_PROJECT`. Only read when a service
/// in the trust config names a `secret`.
fn secret_store(creds: &Path) -> Result<std::sync::Arc<dyn SecretSource>, String> {
    let token = BwsSource::read_token(&creds.join("bws_token"))
        .map_err(|e| format!("secret store: {e}"))?;
    let source = BwsSource::from_env(token).map_err(|e| format!("secret store: {e}"))?;
    Ok(std::sync::Arc::new(source))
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
    let mut opts = OpenOpts::new(origin, bind.to_string());
    match (
        std::env::var("BOOPIE_NTFY_URL"),
        std::env::var("BOOPIE_NTFY_TOPIC"),
    ) {
        (Ok(url), Ok(topic)) if !url.is_empty() && !topic.is_empty() => {
            opts.notifier = Some(ntfy_notifier(&creds, &url, &topic)?);
        }
        (Ok(url), _) if !url.is_empty() => {
            return Err("BOOPIE_NTFY_TOPIC is not set".into());
        }
        (_, Ok(topic)) if !topic.is_empty() => {
            return Err("BOOPIE_NTFY_URL is not set".into());
        }
        _ => {}
    }
    if config.uses_secret_store() {
        opts.secret_store = Some(secret_store(&creds)?);
    }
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
        "boopie {} started: origin {}, proxy {bind}, vaults {listed}",
        env!("CARGO_PKG_VERSION"),
        console.origin(),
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

    let keeper = std::sync::Arc::clone(&console);
    let mut keeper_task = tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(15));
        loop {
            tick.tick().await;
            keeper.housekeeping();
        }
    });

    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .map_err(|err| format!("cannot watch SIGTERM ({})", err.kind()))?;
    let result = tokio::select! {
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
