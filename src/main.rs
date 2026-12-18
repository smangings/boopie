use std::io::{IsTerminal, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use aac_broker::broker::Broker;
use aac_broker::config::{Endpoints, Settings};
use aac_broker::identities;
use aac_broker::push::Notifier;
use aac_broker::secret_grant::SecretService;
use aac_broker::secret_store;
use aac_broker::secrets::{self, Secrets};
use aac_broker::util::{fp_grouped, fp_hex, fp_short};
use aac_broker::{push, relay, web};
use ap_client::DefaultProxyClient;
use ap_proxy_protocol::IdentityKeyPair;
use serde_json::json;

const USAGE: &str = "\
usage: aac-broker                 serve
       aac-broker audit-verify [DIR|-]  verify retained audit files or stdin
       aac-broker state export [--to FILE]
       aac-broker state import FILE [--dry-run] [--sha256 HEX]
       aac-broker init-identity   new identity key: hex on stdout, fingerprint on stderr
       aac-broker healthcheck     GET /healthz on AAC_BROKER_SOCKET (HTTP 200, audit writable)
       aac-broker seal-key        new unseal key: private key on stdout, public key on stderr
       aac-broker seal-pub        public key of the private key on stdin
       aac-broker seal --to PUBLIC NAME
                                  seal the value on stdin: NAME.sealed on stdout
       aac-broker reseal --to PUBLIC NAME
                                  open NAME.sealed on stdin with seal_key in
                                  CREDENTIALS_DIRECTORY, seal it again for PUBLIC";

fn main() -> ExitCode {
    let Ok(args) = std::env::args_os()
        .skip(1)
        .map(|arg| arg.into_string())
        .collect::<Result<Vec<_>, _>>()
    else {
        eprintln!("aac-broker: arguments must be UTF-8");
        return ExitCode::from(2);
    };
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        [] => serve(),
        ["audit-verify", ..] => aac_broker::audit::verify_command(std::env::args_os().skip(2)),
        ["state", rest @ ..] => aac_broker::state_backup::Role::Broker.command(rest),
        ["init-identity"] => init_identity(),
        ["healthcheck"] => healthcheck(),
        [name, rest @ ..] if aac_broker::sealed::is_command(name) => {
            let rest: Vec<String> = rest.iter().map(|s| s.to_string()).collect();
            ExitCode::from(aac_broker::sealed::command("aac-broker", name, &rest))
        }
        ["--version"] => {
            println!("aac-broker {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        _ => {
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
    }
}

/// Probe the unix socket. Exit 0 only on HTTP 200. Missing configuration is a
/// usage error (exit 2); a refused connection or any other status is exit 1.
fn healthcheck() -> ExitCode {
    let path = match std::env::var(aac_broker::socket::SOCKET_VAR) {
        Ok(path) if !path.is_empty() => path,
        _ => {
            eprintln!("aac-broker: {} is not set", aac_broker::socket::SOCKET_VAR);
            return ExitCode::from(2);
        }
    };
    match aac_broker::socket::check_health(&path) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("aac-broker: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Generate an identity offline. stdout gets the key (hex of its COSE
/// encoding, one line); stderr gets only the 64-hex fingerprint.
fn init_identity() -> ExitCode {
    if std::io::stdout().is_terminal() {
        eprintln!("refusing to print a private key to a terminal: redirect stdout");
        return ExitCode::from(2);
    }
    let identity = IdentityKeyPair::generate();
    let key = secrets::encode_identity(&identity);
    let mut out = std::io::stdout().lock();
    if writeln!(out, "{}", key.as_str())
        .and_then(|()| out.flush())
        .is_err()
    {
        eprintln!("cannot write the key to stdout");
        return ExitCode::FAILURE;
    }
    eprintln!("{}", fp_hex(&identity.identity().fingerprint()));
    ExitCode::SUCCESS
}

fn serve() -> ExitCode {
    // Before any thread starts: listenfd clears LISTEN_FDS from the environment.
    let inherited = match inherited_socket() {
        Ok(l) => l,
        Err(e) => {
            eprintln!("aac-broker: {e}");
            return ExitCode::FAILURE;
        }
    };
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("aac-broker: cannot start the runtime ({})", e.kind());
            return ExitCode::FAILURE;
        }
    };
    match runtime.block_on(run(inherited)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("aac-broker: {e}");
            ExitCode::FAILURE
        }
    }
}

/// A socket the supervisor already opened, if it passed one (`LISTEN_FDS=1`).
/// `None` means this process will bind `AAC_BROKER_SOCKET` itself.
fn inherited_socket() -> Result<Option<UnixListener>, String> {
    let mut fds = listenfd::ListenFd::from_env();
    match fds.len() {
        0 => Ok(None),
        1 => {
            let listener = match fds.take_unix_listener(0) {
                Ok(Some(l)) => l,
                Ok(None) => return Err("no socket was inherited".into()),
                Err(e) => {
                    return Err(format!(
                        "the inherited socket is not a unix stream socket ({})",
                        e.kind()
                    ));
                }
            };
            listener
                .set_nonblocking(true)
                .map_err(|e| format!("cannot use the inherited socket ({})", e.kind()))?;
            Ok(Some(listener))
        }
        n => Err(format!(
            "expected exactly one inherited socket (LISTEN_FDS), got {n}"
        )),
    }
}

fn env_dir(name: &str) -> Result<PathBuf, String> {
    let value = std::env::var(name).map_err(|_| format!("{name} is not set"))?;
    aac_broker::socket::require_dir(name, &value)
}

/// The inherited socket, or a unix socket this process binds. Never a TCP port.
fn open_listener(inherited: Option<UnixListener>) -> Result<UnixListener, String> {
    if let Some(listener) = inherited {
        eprintln!("aac-broker: listening on the inherited socket");
        return Ok(listener);
    }
    let path = std::env::var(aac_broker::socket::SOCKET_VAR).map_err(|_| {
        format!(
            "{} is not set and no socket was inherited; the approval page requires a unix socket",
            aac_broker::socket::SOCKET_VAR
        )
    })?;
    let mode = aac_broker::socket::parse_mode(
        std::env::var(aac_broker::socket::SOCKET_MODE_VAR)
            .ok()
            .as_deref(),
    )?;
    let listener = aac_broker::socket::bind_socket(&path, mode)?;
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("cannot use the socket ({})", e.kind()))?;
    eprintln!("aac-broker: listening on {path}");
    Ok(listener)
}

async fn run(inherited: Option<UnixListener>) -> Result<(), String> {
    // Before the credentials, so a missing setting is reported first.
    let Endpoints {
        origin,
        notifiers,
        relay_url: relay,
    } = Endpoints::from_lookup(|k| std::env::var(k).ok())?;
    let creds = env_dir("CREDENTIALS_DIRECTORY")?;
    let state = env_dir("STATE_DIRECTORY")?;
    let mode = std::fs::metadata(&state)
        .map_err(|e| format!("STATE_DIRECTORY: cannot stat ({})", e.kind()))?
        .permissions()
        .mode();
    if mode & 0o077 != 0 {
        return Err(format!(
            "STATE_DIRECTORY must be mode 0700 (mode {:o}); group and other must not have access",
            mode & 0o777
        ));
    }
    let Secrets {
        item,
        identity,
        mut psks,
    } = secrets::load(&creds)?;
    let mut settings = Settings::new(origin.clone());
    settings.schedule = aac_broker::schedule::Schedule::from_env(
        "AAC_BROKER_APPROVAL_SCHEDULE",
        &push::Vars::BROKER,
        &notifiers,
        settings.expiry,
        |backup| {
            let built = backup.build(|name| secrets::load_notifier(&creds, name))?;
            Ok(Arc::new(push::FanOut::new(built)))
        },
    )?;
    let notifiers =
        push::FanOut::new(notifiers.build(|name| secrets::load_notifier(&creds, name))?);
    let notifier_names = notifiers.names().join(", ");
    let notifier: Arc<dyn Notifier> = Arc::new(notifiers);

    let loaded = identities::load(std::env::var_os(identities::FILE_VAR).as_deref(), &creds)?;
    let identities = match loaded {
        Some(loaded) => {
            for psk in &loaded.psks {
                if psks.iter().any(|existing| existing.name == psk.name) {
                    return Err(format!(
                        "identity {} uses a name already in psks.json",
                        psk.name
                    ));
                }
            }
            let identities = loaded.identities;
            psks.extend(loaded.psks);
            Some(identities)
        }
        None => None,
    };

    let metrics =
        aac_broker::metrics::Endpoint::from_env("AAC_BROKER_METRICS_BIND", &creds).await?;
    let own_fp = identity.identity().fingerprint();
    let psk_names: Vec<String> = psks.iter().map(|p| p.name.clone()).collect();
    let item_label = item.label.clone();
    let sinks = aac_broker::audit::Sinks::broker(&creds)?;
    let start = json!({
        "sinks": sinks.names(),
        "fingerprint": fp_grouped(&own_fp), "item_id": item.id, "item_label": item.label,
        "fields": item.field_names(), "psk_names": psk_names, "relay": relay,
        "origin": origin, "metrics": metrics.address(),
    });
    settings.control_directory = std::env::var_os("BOOPIE_CONTROL_DIRECTORY").map(Into::into);
    let broker = Broker::new(
        settings,
        item,
        psk_names.clone(),
        &own_fp,
        &state,
        Arc::clone(&notifier),
    )?;
    let identity_count = identities.as_ref().map(|ids| ids.len()).unwrap_or(0);
    if let Some(identities) = identities {
        broker.set_identity_names(identities.iter().map(|id| id.name.clone()));
        let sources = secret_store::broker(&creds)?;
        let svc = SecretService::open_scoped(
            &state,
            identities,
            sources,
            notifier,
            &origin,
            broker.audit_log(),
            Some(broker.canary_response(None)),
        )?;
        broker.set_secret_service(svc);
    }
    // After the state directory is known-good, and before `start` is audited,
    // so a failure to bind does not record a broker that never listened.
    let listener = open_listener(inherited)?;
    broker.start_audit_sinks(sinks)?;
    broker.audit("start", start)?;
    eprintln!(
        "aac-broker {} started: fingerprint {}, item {item_label}, PSKs {}, secret identities {identity_count}, notifiers {notifier_names}, relay {relay}, metrics {:?}",
        env!("CARGO_PKG_VERSION"),
        fp_short(&own_fp),
        psk_names.join(", "),
        metrics.address()
    );

    let listener = tokio::net::UnixListener::from_std(listener)
        .map_err(|e| format!("cannot use the socket ({})", e.kind()))?;
    let router = web::router(Arc::clone(&broker));
    let mut web_task = tokio::spawn(async move {
        aac_broker_server::serve(
            listener,
            aac_broker_server::server::routing::IntoMakeService::new(router),
        )
        .configure_hyper(|b| b.http1_only())
        .await
    });

    let factory: relay::ProxyFactory =
        Box::new(move || Box::new(DefaultProxyClient::from_url(relay.clone())));
    let mut relay_task = tokio::spawn(relay::run(Arc::clone(&broker), identity, psks, factory));

    let keeper = Arc::clone(&broker);
    let mut keeper_task = tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(15));
        let mut prompts = tokio::time::interval(Duration::from_secs(1));
        prompts.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = tick.tick() => keeper.housekeeping(),
                _ = prompts.tick() => keeper.schedule_tick(),
            }
        }
    });

    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .map_err(|e| format!("cannot watch SIGTERM ({})", e.kind()))?;
    let metrics_broker = broker.clone();
    let result = tokio::select! {
        _ = metrics.serve(move |refused| metrics_broker.render_metrics(refused)) => Err("metrics stopped".to_string()),
        r = &mut web_task => match r {
            Ok(Ok(())) => Err("web server stopped".to_string()),
            Ok(Err(e)) => Err(format!("web server failed ({})", e.kind())),
            Err(_) => Err("web server task failed".to_string()),
        },
        _ = &mut relay_task => Err("relay task stopped".to_string()),
        _ = &mut keeper_task => Err("housekeeping task stopped".to_string()),
        _ = term.recv() => Ok(()),
        _ = tokio::signal::ctrl_c() => Ok(()),
    };
    let waiting = broker.waiting_count();
    let _ = broker.audit("stop", json!({"waiting_dropped": waiting}));
    eprintln!("aac-broker stopping; {waiting} waiting request(s) dropped");
    result
}
