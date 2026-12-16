use std::io::{IsTerminal, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use aac_broker::broker::Broker;
use aac_broker::bws::BwsSource;
use aac_broker::config::{Endpoints, Settings};
use aac_broker::identities;
use aac_broker::push::Notifier;
use aac_broker::secret_grant::SecretService;
use aac_broker::secrets::{self, Secrets};
use aac_broker::util::{fp_grouped, fp_hex, fp_short};
use aac_broker::{push, relay, web};
use ap_client::DefaultProxyClient;
use ap_proxy_protocol::IdentityKeyPair;
use serde_json::json;

const USAGE: &str = "\
usage: aac-broker                 serve
       aac-broker init-identity   new identity key: hex on stdout, fingerprint on stderr
       aac-broker healthcheck     GET /healthz on AAC_BROKER_SOCKET (exit 0 on HTTP 200)
       aac-broker identity mint --name NAME --grant ENV[=always|approval|never]... [--expires-days N]
       aac-broker identity list
       aac-broker identity revoke --name NAME
       aac-broker identity rotate --name NAME
mint and rotate print the token once on stdout; redirect stdout";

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
        ["healthcheck"] => healthcheck(),
        ["--version"] => {
            println!("aac-broker {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        ["identity", ..] => identity_cmd(&args),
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
            "{} is not set and no socket was inherited; the broker never opens a TCP port",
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
            "STATE_DIRECTORY must be mode 0700 (mode {:o}); group and other must not have access",
            mode & 0o777
        ));
    }
    let Secrets {
        item,
        ntfy_token,
        identity,
        mut psks,
    } = secrets::load(&creds)?;
    let notifier: Arc<dyn Notifier> = Arc::new(push::Ntfy::new(&ntfy_topic_url, &ntfy_token)?);
    drop(ntfy_token);

    identities::refuse_legacy(&creds)?;
    let mut identity_store =
        identities::Store::open_env(std::env::var_os(identities::FILE_VAR).as_deref())?;
    if psks.iter().any(|p| p.name == identities::CHANNEL_NAME) {
        return Err(format!(
            "psks.json uses the reserved name {}",
            identities::CHANNEL_NAME
        ));
    }
    let identity_names = if let Some(store) = identity_store.as_mut() {
        let names = store.names()?;
        for name in &names {
            if name == identities::CHANNEL_NAME || psks.iter().any(|p| &p.name == name) {
                return Err(format!(
                    "identity {name} uses a name already in psks.json or the reserved channel name"
                ));
            }
        }
        names
    } else {
        Vec::new()
    };

    let own_fp = identity.identity().fingerprint();
    let psk_names: Vec<String> = psks.iter().map(|p| p.name.clone()).collect();
    if identity_store.is_some() {
        // The channel key is public and is not an identity secret. It is not
        // added to the broker's requester list.
        psks.push(secrets::NamedPsk {
            name: identities::CHANNEL_NAME.to_owned(),
            psk: identities::channel_psk(),
        });
    }
    let item_label = item.label.clone();
    let start = json!({
        "fingerprint": fp_grouped(&own_fp), "item_id": item.id, "item_label": item.label,
        "fields": item.field_names(), "psk_names": psk_names, "relay": relay,
        "origin": origin,
    });
    let broker = Broker::new(
        Settings::new(origin.clone()),
        item,
        psk_names.clone(),
        &own_fp,
        &state,
        Arc::clone(&notifier),
    )?;
    let identity_count = identity_names.len();
    if let Some(store) = identity_store {
        broker.set_identity_names(identity_names);
        let token = BwsSource::read_token(&creds.join("bws_token"))?;
        let source = BwsSource::from_env(token)?;
        let source: Arc<dyn aac_broker::bws::SecretSource> = Arc::new(source);
        let svc = SecretService::open(&state, store, source, Arc::clone(&notifier), &origin)?;
        let audit_broker = Arc::clone(&broker);
        svc.set_use_audit(Arc::new(move |event, fields| {
            let _ = audit_broker.audit(event, fields);
        }));
        let weak = Arc::downgrade(&broker);
        svc.set_deny_check(Arc::new(move |name| {
            weak.upgrade().is_some_and(|b| b.psk_name_denied(name))
        }));
        broker.set_secret_service(svc);
    }
    // After the state directory is known-good, and before `start` is audited,
    // so a failure to bind does not record a broker that never listened.
    let listener = open_listener(inherited)?;
    broker.audit("start", start)?;
    eprintln!(
        "aac-broker {} started: fingerprint {}, item {item_label}, PSKs {}, secret identities {identity_count}, relay {relay}",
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

fn identity_cmd(args: &[String]) -> ExitCode {
    match args.get(1).map(String::as_str) {
        Some("list") if args.len() == 2 => identity_list(),
        Some("revoke") => identity_change(&args[2..], false),
        Some("rotate") => identity_change(&args[2..], true),
        Some("mint") => identity_mint(&args[2..]),
        _ => {
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
    }
}

struct IdentityTools {
    fingerprint: String,
    store: identities::Store,
    audit: aac_broker::audit::AuditFile,
}

fn identity_tools() -> Result<IdentityTools, String> {
    let creds = env_dir("CREDENTIALS_DIRECTORY")?;
    identities::refuse_legacy(&creds)?;
    let bytes = std::fs::read(creds.join(secrets::IDENTITY_FILE))
        .map_err(|e| format!("{}: cannot read ({})", secrets::IDENTITY_FILE, e.kind()))?;
    let key = secrets::parse_identity(&bytes)?;
    let fingerprint = fp_hex(&key.identity().fingerprint());
    drop(key);
    let path = std::env::var(identities::FILE_VAR)
        .map_err(|_| format!("{} is not set", identities::FILE_VAR))?;
    let store = identities::Store::open(std::path::Path::new(&path))?;
    let state = env_dir("STATE_DIRECTORY")?;
    let audit = aac_broker::audit::AuditFile::open(&state)?;
    Ok(IdentityTools {
        fingerprint,
        store,
        audit,
    })
}

fn identity_list() -> ExitCode {
    let mut tools = match identity_tools() {
        Ok(tools) => tools,
        Err(err) => {
            eprintln!("aac-broker: {err}");
            return ExitCode::FAILURE;
        }
    };
    match tools.store.list() {
        Ok(views) => {
            for view in views {
                let state = if view.revoked { "revoked" } else { "active" };
                let expires = view
                    .expires_unix
                    .map(|unix| unix.to_string())
                    .unwrap_or_else(|| "-".into());
                println!("{}\t{state}\t{}\t{expires}", view.name, view.created_unix);
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("aac-broker: {err}");
            ExitCode::FAILURE
        }
    }
}

fn identity_change(args: &[String], rotate: bool) -> ExitCode {
    let Some(name) = name_arg(args) else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    if rotate && std::io::stdout().is_terminal() {
        eprintln!("refusing to print an identity token to a terminal: redirect stdout");
        return ExitCode::from(2);
    }
    let mut tools = match identity_tools() {
        Ok(tools) => tools,
        Err(err) => {
            eprintln!("aac-broker: {err}");
            return ExitCode::FAILURE;
        }
    };
    if rotate {
        let minted = match tools
            .store
            .rotate(name, &tools.fingerprint, identities::now())
        {
            Ok(minted) => minted,
            Err(err) => {
                eprintln!("aac-broker: {err}");
                return ExitCode::FAILURE;
            }
        };
        if let Err(err) = tools
            .audit
            .write("identity_rotate", json!({"name": name, "actor": "cli"}))
        {
            let _ = tools.store.revoke(name);
            eprintln!("aac-broker: {err}");
            return ExitCode::FAILURE;
        }
        if !write_token(&minted.token) {
            let _ = tools.store.revoke(name);
            return ExitCode::FAILURE;
        }
        eprintln!("identity token for {name} (shown once; it is not stored)");
        ExitCode::SUCCESS
    } else {
        let changed = match tools.store.revoke(name) {
            Ok(changed) => changed,
            Err(err) => {
                eprintln!("aac-broker: {err}");
                return ExitCode::FAILURE;
            }
        };
        if let Err(err) = tools
            .audit
            .write("identity_revoke", json!({"name": name, "actor": "cli"}))
        {
            eprintln!("aac-broker: {err}");
            return ExitCode::FAILURE;
        }
        if changed {
            eprintln!("revoked {name}");
        } else {
            eprintln!("{name} was already revoked");
        }
        ExitCode::SUCCESS
    }
}

fn identity_mint(args: &[String]) -> ExitCode {
    let mut name: Option<&str> = None;
    let mut grants = Vec::new();
    let mut days: Option<u64> = None;
    let mut i = 0;
    while i < args.len() {
        let Some(flag) = args.get(i).map(String::as_str) else {
            break;
        };
        let Some(value) = args.get(i + 1) else {
            eprintln!("aac-broker: {flag} needs a value");
            return ExitCode::from(2);
        };
        match flag {
            "--name" => name = Some(value),
            "--grant" => match identities::parse_grant_spec(value) {
                Ok(grant) => grants.push(grant),
                Err(err) => {
                    eprintln!("aac-broker: {err}");
                    return ExitCode::from(2);
                }
            },
            "--expires-days" => match value.parse::<u64>() {
                Ok(n) => days = Some(n),
                Err(_) => {
                    eprintln!("aac-broker: --expires-days must be a number");
                    return ExitCode::from(2);
                }
            },
            _ => {
                eprintln!("{USAGE}");
                return ExitCode::from(2);
            }
        }
        i += 2;
    }
    let Some(name) = name else {
        eprintln!("aac-broker: identity mint needs --name");
        return ExitCode::from(2);
    };
    if grants.is_empty() {
        eprintln!("aac-broker: identity mint needs at least one --grant");
        return ExitCode::from(2);
    }
    if std::io::stdout().is_terminal() {
        eprintln!("refusing to print an identity token to a terminal: redirect stdout");
        return ExitCode::from(2);
    }
    let now = identities::now();
    let expires = match days {
        Some(days) => match identities::expiry_from_days(now, days) {
            Ok(expires) => Some(expires),
            Err(err) => {
                eprintln!("aac-broker: {err}");
                return ExitCode::from(2);
            }
        },
        None => None,
    };
    let mut tools = match identity_tools() {
        Ok(tools) => tools,
        Err(err) => {
            eprintln!("aac-broker: {err}");
            return ExitCode::FAILURE;
        }
    };
    let grant_names: Vec<String> = grants.iter().map(|grant| grant.secret.clone()).collect();
    let minted = match tools
        .store
        .mint(name, grants, expires, &tools.fingerprint, now)
    {
        Ok(minted) => minted,
        Err(err) => {
            eprintln!("aac-broker: {err}");
            return ExitCode::FAILURE;
        }
    };
    if let Err(err) = tools.audit.write(
        "identity_mint",
        json!({
            "name": name,
            "actor": "cli",
            "expiry": expires,
            "grants": grant_names,
        }),
    ) {
        let _ = tools.store.revoke(name);
        eprintln!("aac-broker: {err}");
        return ExitCode::FAILURE;
    }
    if !write_token(&minted.token) {
        let _ = tools.store.revoke(name);
        return ExitCode::FAILURE;
    }
    eprintln!("identity token for {name} (shown once; it is not stored)");
    ExitCode::SUCCESS
}

fn name_arg(args: &[String]) -> Option<&str> {
    match args {
        [flag, name] if flag == "--name" && !name.is_empty() => Some(name),
        _ => None,
    }
}

/// Stdout gets the token and nothing else. A failed write revokes the caller.
fn write_token(token: &str) -> bool {
    let mut out = std::io::stdout().lock();
    if writeln!(out, "{token}").and_then(|()| out.flush()).is_err() {
        eprintln!("cannot write the token to stdout");
        return false;
    }
    true
}
