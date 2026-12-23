//! SSH keys in the trust file: keys boopie holds and signs with, and where
//! each one may sign.
//!
//! A key lives in a vault, next to its services. It names its private key
//! (a file in the credentials directory, or a secret in the secret store),
//! and its public key, so it can be listed without reading the private one.
//! `hosts` say where it may sign an SSH login, matched by the host's own
//! ed25519 key. `repos` say which repositories it may sign git commits and
//! tags for. Each entry has its own permission.

use std::collections::HashSet;

use serde::Deserialize;

use super::config::{Permission, Source, path_matches};
use crate::git_sign::{valid_repo, valid_repo_pattern};
use crate::identities::valid_env_name;
use crate::secrets::valid_name;
use crate::ssh::{PublicKey, valid_user};

const MAX_ENTRIES: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SshKey {
    pub name: String,
    pub source: Source,
    pub public: PublicKey,
    pub hosts: Vec<SshHost>,
    pub repos: Vec<SshRepo>,
}

/// One host a key may sign a login for. `users` empty means any user.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SshHost {
    pub name: String,
    pub host_key: PublicKey,
    pub users: Vec<String>,
    pub permission: Permission,
    pub step_up: bool,
    pub two_person: bool,
}

/// Repositories a key may sign for. `repo` is `host/path`, and `*` matches
/// any run of characters, slashes included. The first match decides.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SshRepo {
    pub repo: String,
    pub permission: Permission,
    pub step_up: bool,
    pub two_person: bool,
}

impl SshKey {
    /// `file` or `secret_store`, for the audit log.
    pub fn source_kind(&self) -> &'static str {
        match self.source {
            Source::File(_) => "file",
            Source::SecretStore(_) => "secret_store",
            Source::OAuth(_) | Source::Mint(_) => "other",
        }
    }

    /// The host whose ed25519 key is `host_key`.
    pub fn host(&self, host_key: &PublicKey) -> Option<&SshHost> {
        self.hosts.iter().find(|host| host.host_key == *host_key)
    }

    /// The first repo entry that matches `repo`.
    pub fn repo(&self, repo: &str) -> Option<&SshRepo> {
        if !valid_repo(repo) {
            return None;
        }
        self.repos
            .iter()
            .find(|entry| path_matches(&entry.repo, repo))
    }
}

impl SshHost {
    pub fn allows_user(&self, user: &str) -> bool {
        self.users.is_empty() || self.users.iter().any(|u| u == user)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawSshKey {
    name: String,
    #[serde(default)]
    value_file: Option<String>,
    #[serde(default)]
    secret: Option<String>,
    public_key: String,
    #[serde(default)]
    hosts: Vec<RawSshHost>,
    #[serde(default)]
    repos: Vec<RawSshRepo>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSshHost {
    name: String,
    host_key: String,
    #[serde(default)]
    users: Vec<String>,
    permission: Permission,
    #[serde(default)]
    step_up: bool,
    #[serde(default)]
    two_person: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSshRepo {
    repo: String,
    permission: Permission,
    #[serde(default)]
    step_up: bool,
    #[serde(default)]
    two_person: bool,
}

/// Check a vault's keys: names and public keys are unique in the vault.
pub(super) fn parse_keys(raw: Vec<RawSshKey>, label: &str) -> Result<Vec<SshKey>, String> {
    let mut names = HashSet::new();
    let mut publics = Vec::new();
    let mut keys = Vec::with_capacity(raw.len());
    for (i, key) in raw.into_iter().enumerate() {
        let klabel = format!("{label}.ssh_keys[{i}]");
        if !names.insert(key.name.clone()) {
            return Err(format!(
                "{klabel}: ssh key name {} is used twice in this vault",
                key.name
            ));
        }
        let key = key.into_key(&klabel)?;
        if publics.contains(&key.public) {
            return Err(format!(
                "{klabel}.public_key: the same key is listed twice in this vault"
            ));
        }
        publics.push(key.public.clone());
        keys.push(key);
    }
    Ok(keys)
}

impl RawSshKey {
    fn into_key(self, label: &str) -> Result<SshKey, String> {
        if !valid_name(&self.name) {
            return Err(format!(
                "{label}.name: must be 1-64 of A-Z a-z 0-9 . _ -, starting with a letter or digit"
            ));
        }
        let source = match (self.value_file, self.secret) {
            (Some(file), None) if valid_name(&file) => Source::File(file),
            (Some(_), None) => {
                return Err(format!(
                    "{label}.value_file: must be a file name, not a path"
                ));
            }
            (None, Some(name)) if valid_env_name(&name) => Source::SecretStore(name),
            (None, Some(_)) => {
                return Err(format!(
                    "{label}.secret: must be 1-64 of A-Z a-z 0-9 _, not starting with a digit"
                ));
            }
            _ => return Err(format!("{label}: set exactly one of value_file or secret")),
        };
        let public = PublicKey::parse_line(&self.public_key)
            .map_err(|e| format!("{label}.public_key: {e}"))?;
        if self.hosts.is_empty() && self.repos.is_empty() {
            return Err(format!("{label}: list at least one host or repo"));
        }
        if self.hosts.len() > MAX_ENTRIES || self.repos.len() > MAX_ENTRIES {
            return Err(format!(
                "{label}: at most {MAX_ENTRIES} hosts and {MAX_ENTRIES} repos"
            ));
        }
        let mut host_names = HashSet::new();
        let mut host_keys: Vec<PublicKey> = Vec::new();
        let mut hosts = Vec::with_capacity(self.hosts.len());
        for (i, host) in self.hosts.into_iter().enumerate() {
            let hlabel = format!("{label}.hosts[{i}]");
            if !valid_name(&host.name) {
                return Err(format!(
                    "{hlabel}.name: must be 1-64 of A-Z a-z 0-9 . _ -, starting with a letter or digit"
                ));
            }
            if !host_names.insert(host.name.clone()) {
                return Err(format!("{hlabel}: host name {} is used twice", host.name));
            }
            let host_key = PublicKey::parse_line(&host.host_key)
                .map_err(|e| format!("{hlabel}.host_key: {e}"))?;
            if host_keys.contains(&host_key) {
                return Err(format!("{hlabel}.host_key: this host key is listed twice"));
            }
            host_keys.push(host_key.clone());
            let mut users: Vec<String> = Vec::new();
            for user in host.users {
                if !valid_user(&user) {
                    return Err(format!(
                        "{hlabel}.users: {user:?} is not 1-64 of A-Z a-z 0-9 . _ - @"
                    ));
                }
                if !users.contains(&user) {
                    users.push(user);
                }
            }
            hosts.push(SshHost {
                name: host.name,
                host_key,
                users,
                permission: host.permission,
                step_up: host.step_up,
                two_person: host.two_person,
            });
        }
        let mut repos: Vec<SshRepo> = Vec::with_capacity(self.repos.len());
        for (i, repo) in self.repos.into_iter().enumerate() {
            let rlabel = format!("{label}.repos[{i}]");
            if !valid_repo_pattern(&repo.repo) {
                return Err(format!(
                    "{rlabel}.repo: must be host/path, such as example.com/team/project, \
with A-Z a-z 0-9 . _ - / and at most 8 *, 200 characters in all"
                ));
            }
            if repos.iter().any(|r| r.repo == repo.repo) {
                return Err(format!("{rlabel}.repo: {} is listed twice", repo.repo));
            }
            repos.push(SshRepo {
                repo: repo.repo,
                permission: repo.permission,
                step_up: repo.step_up,
                two_person: repo.two_person,
            });
        }
        Ok(SshKey {
            name: self.name,
            source,
            public,
            hosts,
            repos,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::console::config::TrustConfig;
    use crate::ssh::PrivateKey;

    pub(crate) fn line(seed: u8) -> String {
        PrivateKey::from_seed(&[seed; 32]).public().line("")
    }

    fn one_key(key: &str) -> Result<SshKey, String> {
        let json = format!(r#"{{"vaults":[{{"name":"a","ssh_keys":[{key}]}}]}}"#);
        TrustConfig::parse(json.as_bytes()).map(|cfg| cfg.vaults[0].ssh_keys[0].clone())
    }

    #[test]
    fn a_key_with_hosts_and_repos_parses() {
        let key = one_key(&format!(
            r#"{{"name":"deploy","value_file":"deploy.key","public_key":"{} deploy@example",
            "hosts":[{{"name":"build","host_key":"{}","users":["deploy","deploy"],"permission":"approval"}}],
            "repos":[{{"repo":"example.com/team/project","permission":"always"}},
                     {{"repo":"example.com/team/*","permission":"approval"}}]}}"#,
            line(1),
            line(2)
        ))
        .expect("key");
        assert_eq!(key.source, Source::File("deploy.key".into()));
        assert_eq!(key.source_kind(), "file");
        assert_eq!(key.hosts[0].users, vec!["deploy"]);
        assert!(key.hosts[0].allows_user("deploy"));
        assert!(!key.hosts[0].allows_user("root"));
        let host = PublicKey::parse_line(&line(2)).expect("host");
        assert_eq!(key.host(&host).map(|h| h.name.as_str()), Some("build"));
        assert!(key.host(&key.public).is_none());
        assert_eq!(
            key.repo("example.com/team/project").map(|r| r.permission),
            Some(Permission::Always)
        );
        assert_eq!(
            key.repo("example.com/team/other").map(|r| r.permission),
            Some(Permission::Approval)
        );
        assert!(key.repo("example.com/elsewhere/project").is_none());
        assert!(key.repo("example.com/team/../x").is_none());
    }

    #[test]
    fn key_fields_are_checked_when_the_config_loads() {
        let host = |extra: &str| {
            format!(
                r#""hosts":[{{"name":"h","host_key":"{}","permission":"always"{extra}}}]"#,
                line(2)
            )
        };
        let key = |fields: &str| format!(r#"{{"name":"k","public_key":"{}",{fields}}}"#, line(1));
        let cases = [
            (key(&host("")), "exactly one of value_file or secret"),
            (
                key(&format!(r#""value_file":"a/b",{}"#, host(""))),
                ".value_file:",
            ),
            (
                key(&format!(r#""secret":"not-a-name",{}"#, host(""))),
                ".secret:",
            ),
            (key(r#""value_file":"k""#), "at least one host or repo"),
            (
                format!(
                    r#"{{"name":"k","value_file":"k","public_key":"ssh-rsa AAAA",{}}}"#,
                    host("")
                ),
                ".public_key:",
            ),
            (
                key(
                    r#""value_file":"k","hosts":[{"name":"h","host_key":"nope","permission":"always"}]"#,
                ),
                ".host_key:",
            ),
            (
                key(&format!(
                    r#""value_file":"k",{}"#,
                    host(r#","users":["a b"]"#)
                )),
                ".users:",
            ),
            (
                key(
                    r#""value_file":"k","repos":[{"repo":"https://example.com/x","permission":"always"}]"#,
                ),
                ".repo:",
            ),
            (
                key(r#""value_file":"k","repos":[{"repo":"Example.com/x","permission":"always"}]"#),
                ".repo:",
            ),
            (
                key(
                    r#""value_file":"k","repos":[{"repo":"example.com/x","permission":"always"},{"repo":"example.com/x","permission":"never"}]"#,
                ),
                "twice",
            ),
            (
                key(&format!(r#""value_file":"k",{},"password":"x""#, host(""))),
                "password",
            ),
        ];
        for (json, want) in cases {
            let err = one_key(&json).expect_err(&json);
            assert!(err.contains(want), "{json}: {err}");
        }
        let twice = format!(
            r#"{{"vaults":[{{"name":"a","ssh_keys":[{},{}]}}]}}"#,
            format_args!(
                r#"{{"name":"one","value_file":"k","public_key":"{}","repos":[{{"repo":"*","permission":"never"}}]}}"#,
                line(1)
            ),
            format_args!(
                r#"{{"name":"two","value_file":"k","public_key":"{}","repos":[{{"repo":"*","permission":"never"}}]}}"#,
                line(1)
            ),
        );
        let err = TrustConfig::parse(twice.as_bytes()).expect_err("same key twice");
        assert!(err.contains("listed twice"), "{err}");
    }
}
