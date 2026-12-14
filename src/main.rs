use std::io::{IsTerminal, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use aac_broker::broker::Broker;
use aac_broker::config::{Endpoints, Settings};
use aac_broker::secrets::{self, Secrets};
use aac_broker::util::{fp_grouped, fp_hex, fp_short};
use aac_broker::{push, relay, web};
use ap_client::DefaultProxyClient;
use ap_proxy_protocol::IdentityKeyPair;
use serde_json::json;

const USAGE: &str = "usage: aac-broker                 serve (started by systemd)\n       aac-broker init-identity   new identity key: hex on stdout, fingerprint on stderr";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        [] => serve(),
        ["init-identity"] => init_identity(),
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
    let listener = match take_socket() {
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
    match runtime.block_on(run(listener)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("aac-broker: {e}");
            ExitCode::FAILURE
        }
    }
}

/// The listening socket systemd passes. The broker never opens one itself.
fn take_socket() -> Result<UnixListener, String> {
    let mut fds = listenfd::ListenFd::from_env();
    if fds.len() != 1 {
        return Err(format!(
            "expected exactly one socket from systemd (LISTEN_FDS), got {}; the broker never opens its own",
            fds.len()
        ));
    }
    let listener = match fds.take_unix_listener(0) {
        Ok(Some(l)) => l,
        Ok(None) => return Err("no socket from systemd".into()),
        Err(e) => {
            return Err(format!(
                "the socket from systemd is not a unix stream socket ({})",
                e.kind()
            ));
        }
    };
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("cannot use the socket ({})", e.kind()))?;
    Ok(listener)
}

fn env_dir(name: &str) -> Result<PathBuf, String> {
    let value =
        std::env::var(name).map_err(|_| format!("{name} is not set (run under systemd)"))?;
    if value.is_empty() || value.contains(':') {
        return Err(format!("{name} must name exactly one directory"));
    }
    let path = PathBuf::from(value);
    if !path.is_dir() {
        return Err(format!("{name} is not a directory"));
    }
    Ok(path)
}

async fn run(listener: UnixListener) -> Result<(), String> {
    // Before the credentials, so a missing setting is reported first.
    let Endpoints {
        origin,
        ntfy_topic_url,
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
            "STATE_DIRECTORY must not be readable by others (mode {:o}, want 0700)",
            mode & 0o777
        ));
    }
    let Secrets {
        item,
        ntfy_token,
        identity,
        psks,
    } = secrets::load(&creds)?;
    let notifier = push::Ntfy::new(&ntfy_topic_url, &ntfy_token)?;
    drop(ntfy_token);

    let own_fp = identity.identity().fingerprint();
    let psk_names: Vec<String> = psks.iter().map(|p| p.name.clone()).collect();
    let item_label = item.label.clone();
    let start = json!({
        "fingerprint": fp_grouped(&own_fp), "item_id": item.id, "item_label": item.label,
        "fields": item.field_names(), "psk_names": psk_names, "relay": relay,
        "origin": origin,
    });
    let broker = Broker::new(
        Settings::new(origin),
        item,
        psk_names.clone(),
        &own_fp,
        &state,
        Arc::new(notifier),
    )?;
    broker.audit("start", start)?;
    eprintln!(
        "aac-broker {} started: fingerprint {}, item {item_label}, PSKs {}, relay {relay}",
        env!("CARGO_PKG_VERSION"),
        fp_short(&own_fp),
        psk_names.join(", ")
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
        loop {
            tick.tick().await;
            keeper.housekeeping();
        }
    });

    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .map_err(|e| format!("cannot watch SIGTERM ({})", e.kind()))?;
    let result = tokio::select! {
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
