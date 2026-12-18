//! The parent owns issuance, the local listener and revocation. No session
//! file, including on error. The issuer's hard deadline covers lost replies.
use std::ffi::OsString;
use std::io::Write;
use std::path::Path;
use std::process::{Command, ExitCode};
use std::time::Duration;

use rustix::process::{Pid, Signal, kill_process};
use tokio::signal::unix::{Signal as SignalStream, SignalKind, signal};
use tokio::time::{sleep, timeout};

use super::{ChildEnv, child_exit_code, https, prepare, start_failure_code};
use crate::session_client::{Client, Error, RunScope};
use Error::{Failed, Usage};

pub fn run_temporary(
    argv: &[OsString],
    env: &ChildEnv,
    services: Option<Vec<String>>,
) -> Result<ExitCode, Error> {
    let proxy = env.proxy.as_deref().ok_or(Usage("set BOOPIE_PROXY_URL"))?;
    let key =
        std::env::var_os("BOOPIE_MACHINE_KEY_FILE").ok_or(Usage("set BOOPIE_MACHINE_KEY_FILE"))?;
    let scope = services.map_or(RunScope::VaultDefault, RunScope::Services);
    let mut cmd = Command::new(argv.first().ok_or(Usage("missing command"))?);
    cmd.args(&argv[1..]);
    prepare(&mut cmd, env);
    // Clear both inherited settings and the direct proxy set by prepare().
    // A clean environment still gets the authenticated local URL below.
    let proxy_setting = |name: &[u8]| {
        ["http_proxy", "https_proxy", "all_proxy", "no_proxy"]
            .iter()
            .any(|key| name.eq_ignore_ascii_case(key.as_bytes()))
    };
    if env.inherit_env {
        // Some clients lowercase variable names before looking up proxies.
        for (name, _) in std::env::vars_os() {
            if proxy_setting(name.as_encoded_bytes()) {
                cmd.env_remove(name);
            }
        }
    }
    let reserved = [
        "BOOPIE_PROXY_URL",
        "BOOPIE_PROFILE",
        "BOOPIE_SESSION",
        "BOOPIE_MACHINE_KEY_FILE",
        "BOOPIE_ISSUER_URL",
        "BOOPIE_ISSUER_CA_FILE",
        "BOOPIE_ISSUER_KEY_FILE",
        "BOOPIE_PROXY_CA_FILE",
    ];
    if env
        .secrets
        .iter()
        .any(|(target, _)| reserved.contains(&target.as_str()) || proxy_setting(target.as_bytes()))
    {
        return Err(Usage("reserved variable for a command-scoped run"));
    }
    for name in reserved {
        cmd.env_remove(name);
    }
    let tls = https::configure_ca(&mut cmd).map_err(Usage)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| Failed("cannot start session client"))?;
    runtime.block_on(async {
        let issuer = Client::from_env()?;
        // Register before issuance. Collect the reply even on interruption so
        // we can self-end, then check queued signals before starting a child.
        let mut signals = Signals::new().map_err(|_| Failed("cannot monitor signals"))?;
        let token = issuer.start_run(Path::new(&key), scope).await?;
        // No early returns between receiving the token and self-end.
        let result = tokio::select! {
            biased;
            sig = signals.before_spawn() => Ok(signal_exit(sig)),
            bound = https::bind(&mut cmd, proxy, &token, true, tls) => match bound {
                Ok((listener, adapter)) => {
                    supervise(cmd, signals.termination(), https::serve(listener, adapter)).await
                }
                Err(message) => Err(Failed(message)),
            },
        };
        if !matches!(
            timeout(Duration::from_secs(5), issuer.end_run(&token)).await,
            Ok(Ok(()))
        ) {
            let _ = writeln!(
                std::io::stderr(),
                "boopie: could not confirm session end; check the console or wait for expiry"
            );
        }
        result
    })
}

struct Signals {
    term: SignalStream,
    hup: SignalStream,
    int: SignalStream,
    quit: SignalStream,
}

impl Signals {
    fn new() -> std::io::Result<Self> {
        Ok(Self {
            term: signal(SignalKind::terminate())?,
            hup: signal(SignalKind::hangup())?,
            int: signal(SignalKind::interrupt())?,
            quit: signal(SignalKind::quit())?,
        })
    }

    async fn before_spawn(&mut self) -> Signal {
        tokio::select! {
            _ = self.term.recv() => Signal::TERM,
            _ = self.hup.recv() => Signal::HUP,
            _ = self.int.recv() => Signal::INT,
            _ = self.quit.recv() => Signal::QUIT,
        }
    }

    // The foreground child receives terminal INT/QUIT directly. Keep our
    // handlers installed, but let the child decide whether to continue.
    async fn termination(&mut self) -> Signal {
        tokio::select! {
            _ = self.term.recv() => Signal::TERM,
            _ = self.hup.recv() => Signal::HUP,
        }
    }
}

fn signal_exit(sig: Signal) -> ExitCode {
    ExitCode::from(128 + sig.as_raw() as u8)
}

async fn supervise(
    cmd: Command,
    stop: impl Future<Output = Signal>,
    relay: impl Future<Output = ()>,
) -> Result<ExitCode, Error> {
    let mut child = match tokio::process::Command::from(cmd)
        .kill_on_drop(true)
        .spawn()
    {
        Ok(child) => child,
        Err(err) => {
            // A broken stderr must not panic before the issuer is notified.
            let _ = writeln!(
                std::io::stderr(),
                "boopie: cannot start the command ({})",
                err.kind()
            );
            return Ok(ExitCode::from(start_failure_code(err.kind())));
        }
    };
    // Forward once. Keep polling the same relay and wait future throughout
    // the grace period, including while the child makes cleanup requests.
    let pid = child.id().and_then(|id| Pid::from_raw(id as i32));
    let deadline = async {
        let sig = stop.await;
        if let Some(pid) = pid {
            let _ = kill_process(pid, sig);
        }
        sleep(Duration::from_secs(2)).await;
        sig
    };
    let result = tokio::select! {
        biased;
        status = child.wait() => return status.map(|s| ExitCode::from(child_exit_code(s)))
            .map_err(|_| Failed("cannot wait for the command")),
        sig = deadline => Ok(signal_exit(sig)),
        _ = relay => Err(Failed("local proxy stopped")),
    };
    // Deadline or relay failure: stop serving, force termination and reap
    // before the caller asks the issuer to end the session.
    child
        .kill()
        .await
        .map_err(|_| Failed("cannot stop the command"))?;
    result
}
