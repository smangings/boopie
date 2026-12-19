//! The parent owns issuance, the local listener and revocation. No session
//! file, including on error. The issuer's hard deadline covers lost replies.
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, ExitCode};
use std::time::Duration;

use rustix::process::{Pid, Signal, kill_process};
use tokio::signal::unix::{Signal as SignalStream, SignalKind, signal};
use tokio::time::{sleep, timeout};

use super::{ChildEnv, PreparedChild, Release, child_exit_code, git, https, start_failure_code};
use crate::session_client::{Client, Error, RunScope};
use Error::{Failed, Usage};

#[cfg(target_os = "linux")]
mod bound;
#[cfg(target_os = "linux")]
pub use bound::run_bound;

const RESERVED: &[&str] = &[
    "BOOPIE_PROXY_URL",
    "BOOPIE_PROFILE",
    "BOOPIE_SESSION",
    "BOOPIE_MACHINE_KEY_FILE",
    "BOOPIE_ISSUER_URL",
    "BOOPIE_ISSUER_CA_FILE",
    "BOOPIE_ISSUER_KEY_FILE",
    "BOOPIE_PROXY_CA_FILE",
    "BOOPIE_RUN_SOCKET",
    "BOOPIE_RUN_UID",
    "BOOPIE_PROXY_SOCKET",
];

fn proxy_setting(name: &[u8]) -> bool {
    ["http_proxy", "https_proxy", "all_proxy", "no_proxy"]
        .iter()
        .any(|key| name.eq_ignore_ascii_case(key.as_bytes()))
}

fn check_target(name: &str) -> Result<(), Error> {
    if RESERVED.contains(&name) || proxy_setting(name.as_bytes()) {
        return Err(Usage("reserved variable for a command-scoped run"));
    }
    Ok(())
}

fn machine_file() -> Result<PathBuf, Error> {
    std::env::var_os("BOOPIE_MACHINE_KEY_FILE")
        .map(PathBuf::from)
        .ok_or(Usage("set BOOPIE_MACHINE_KEY_FILE"))
}

/// Fail locally before asking for a secret approval. Don't hold a machine key
/// or an open session across that wait; validate the files again at use time.
pub fn preflight_temporary(release: &Release) -> Result<(), Error> {
    if let Release::Secrets(mappings) = release {
        for mapping in mappings {
            check_target(&mapping.env)?;
        }
    }
    Client::preflight_run(&machine_file()?)?;
    https::ca_bundle().map_err(Usage)?;
    Ok(())
}

pub fn run_temporary(
    prepared: PreparedChild,
    env: &ChildEnv,
    services: Option<Vec<String>>,
) -> Result<ExitCode, Error> {
    let proxy = env.proxy.as_deref().ok_or(Usage("set BOOPIE_PROXY_URL"))?;
    let key = machine_file()?;
    // Bundle targets are known only once the broker has resolved the bundle.
    for (name, _) in &env.secrets {
        check_target(name)?;
    }
    let scope = services.map_or(RunScope::VaultDefault, RunScope::Services);
    let PreparedChild {
        mut cmd,
        mut isolation,
        git: guard,
        ..
    } = prepared;
    if guard.is_some() {
        git::check_release(&env.secrets).map_err(Usage)?;
    }
    for (name, value) in &env.secrets {
        cmd.env(name, value.as_str());
    }
    // Clear both inherited settings and the direct proxy set by prepare().
    // A clean environment still gets the authenticated local URL below.
    clear_proxy(&mut cmd, env.inherit_env);
    let tls = https::configure_ca(&mut cmd).map_err(Usage)?;
    if guard.is_some() && !tls {
        return Err(Usage("--git-host requires BOOPIE_PROXY_CA_FILE"));
    }
    let ordinary;
    let (runtime, listener, launcher) = match isolation.as_mut() {
        Some(isolated) => (
            &isolated.runtime,
            Some(
                isolated
                    .listener
                    .take()
                    .ok_or(Failed("missing private proxy"))?,
            ),
            Some(&mut isolated.launcher),
        ),
        None => {
            ordinary = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|_| Failed("cannot start session client"))?;
            (&ordinary, None, None)
        }
    };
    runtime.block_on(async {
        let issuer = Client::from_env()?;
        // Register before issuance. Collect the reply even on interruption so
        // we can self-end, then check queued signals before starting a child.
        let mut signals = Signals::new().map_err(|_| Failed("cannot monitor signals"))?;
        let token = issuer.start_run(&key, scope).await?;
        // No early returns between receiving the token and self-end.
        let result = tokio::select! {
            biased;
            sig = signals.before_spawn() => Ok(signal_exit(sig)),
            bound = https::bind(&mut cmd, proxy, &token, true, tls, listener) => match bound {
                Ok((listener, adapter)) => {
                    let child = match launcher {
                        Some(launcher) => launcher.launch(&cmd, env.inherit_env).await,
                        None => tokio::process::Command::from(cmd).kill_on_drop(true).spawn(),
                    };
                    supervise(child, signals.termination(), |_| https::serve(listener, adapter)).await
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

fn clear_proxy(cmd: &mut Command, inherit: bool) {
    if inherit {
        // Some clients lowercase variable names before looking up proxies.
        for (name, _) in std::env::vars_os() {
            if proxy_setting(name.as_encoded_bytes()) {
                cmd.env_remove(name);
            }
        }
    }
    for name in RESERVED {
        cmd.env_remove(name);
    }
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

async fn supervise<F: Future<Output = ()>>(
    child: std::io::Result<tokio::process::Child>,
    stop: impl Future<Output = Signal>,
    relay: impl FnOnce(Option<Pid>) -> F,
) -> Result<ExitCode, Error> {
    let mut child = match child {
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
        _ = relay(pid) => Err(Failed("local proxy stopped")),
    };
    // Deadline or relay failure: stop serving, force termination and reap
    // before the caller asks the issuer to end the session.
    child
        .kill()
        .await
        .map_err(|_| Failed("cannot stop the command"))?;
    result
}

#[tokio::test]
async fn losing_the_proxy_stops_and_reaps_the_command() {
    use rustix::process::{WaitOptions, waitpid};
    let child = tokio::process::Command::new("sleep")
        .arg("30")
        .kill_on_drop(true)
        .spawn()
        .expect("start command");
    let pid = Pid::from_raw(child.id().expect("id") as i32).expect("pid");
    let result = timeout(
        Duration::from_secs(5),
        supervise(
            Ok(child),
            std::future::pending(),
            |_| std::future::ready(()),
        ),
    )
    .await
    .expect("bounded teardown");
    assert!(matches!(result, Err(Failed("local proxy stopped"))));
    assert!(matches!(
        waitpid(Some(pid), WaitOptions::NOHANG),
        Err(rustix::io::Errno::CHILD)
    ));
}
