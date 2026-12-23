//! Offline completion for the hand-parsed CLI. Only build-time literals go
//! into the scripts. Shell words are matched as data, never run or printed.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::io::{self, Write};
use std::process::ExitCode;

pub(super) fn command(mut args: impl Iterator<Item = OsString>) -> ExitCode {
    let shell = args.next();
    let script = match (shell.as_deref().and_then(|s| s.to_str()), args.next()) {
        (Some("bash"), None) => render(Shell::Bash),
        (Some("zsh"), None) => render(Shell::Zsh),
        (Some("fish"), None) => render(Shell::Fish),
        _ => {
            eprintln!("usage: boopie completions bash|zsh|fish");
            return ExitCode::from(2);
        }
    };
    let mut out = io::stdout().lock();
    if out
        .write_all(script.as_bytes())
        .and_then(|()| out.flush())
        .is_err()
    {
        eprintln!("boopie: cannot write completion script");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

// One row per public path. A trailing '=' marks an option taking one
// argument; '@' consumes one arbitrary positional without offering values.
// Prefixes are inferred, so adding a subcommand doesn't require editing
// each shell or listing its parents separately.
const COMMANDS: &[(&str, &str)] = &[
    ("", "--help -h --version"),
    ("help", ""),
    ("completions bash", ""),
    ("completions zsh", ""),
    ("completions fish", ""),
    ("audit-verify", ""),
    ("sessions create", "--service= --hours="),
    ("connect", ""),
    ("status", OUTPUT),
    ("services", OUTPUT),
    ("check", OUTPUT),
    (
        "request",
        "--service= --tool= --for= --reason= -o= --output=",
    ),
    ("ssh-keys", OUTPUT),
    ("ssh-agent", "--socket= --"),
    ("-Y sign", "-n= -f= -U"),
    ("secrets", OUTPUT),
    ("secret read", ""),
    ("attach", "--help -h"),
    ("attach claude", "--dry-run"),
    ("attach codex", "--dry-run"),
    ("attach generic", "--dry-run"),
    (
        "exec",
        "--attached= --git-host= --no-inherit-env --shell= --",
    ),
    (
        "run",
        "--enforce --bind-process --secret= --bundle= --services= --git-host= --no-inherit-env --shell= --",
    ),
    ("state export", "--to="),
    ("state import @", "--dry-run --sha256="),
    ("seal-key", ""),
    ("seal-pub", ""),
    ("seal", "--to="),
    ("reseal", "--to="),
    ("admin secret set", "--scope="),
    ("admin secret rotate", "--scope="),
    ("admin secret delete", "--scope="),
    ("admin kill-switch on", ""),
    ("admin kill-switch off", ""),
    ("admin kill-switch status", ""),
    ("admin sessions list", ""),
    ("admin sessions get", ""),
    ("admin sessions create", "--hours="),
    ("admin sessions extend", ""),
    ("admin sessions end", ""),
    ("admin services add", ""),
    ("admin services remove", ""),
    ("admin grants list", ""),
    ("admin grants set @ @ always", ""),
    ("admin grants set @ @ approval", ""),
    ("admin grants set @ @ never", ""),
    ("admin grants revoke", ""),
    ("admin approvals list", ""),
    ("admin approvals approve", "--minutes= --remember"),
    ("admin approvals break-glass", ""),
    ("admin approvals deny", ""),
    ("admin windows list", ""),
    ("admin windows revoke", ""),
    ("admin reload", ""),
    ("update", "--check --version= --key= --from= --help -h"),
    ("healthcheck", ""),
    ("config check", "--config= -o= --output="),
    ("config test", "--config= --require-coverage -o= --output="),
];
const OUTPUT: &str = "-o= --output=";
const CLIENT: &str = "--profile= --identity-file=";

#[derive(Clone, Copy)]
enum Shell {
    Bash,
    Zsh,
    Fish,
}

// Separate path traversal from option consumption: an option value that
// looks like a command must not change the current path. All value-taking
// flags have the same arity (except the terminal top-level --version).
#[derive(Default)]
struct Grammar {
    candidates: BTreeMap<&'static str, Vec<&'static str>>,
    transitions: Vec<(&'static str, &'static str, &'static str)>,
    takes_value: BTreeSet<&'static str>,
}

impl Grammar {
    fn offer(&mut self, node: &'static str, words: &'static str) {
        for spec in words.split_ascii_whitespace() {
            let word = spec.trim_end_matches('=');
            if word != spec {
                self.takes_value.insert(word);
            }
            self.candidates.entry(node).or_default().push(word);
        }
    }
}

fn inventory() -> Grammar {
    let mut paths = BTreeMap::new();
    for &(path, flags) in COMMANDS {
        paths.insert(path, flags);
        let mut prefix = path;
        while let Some((parent, _)) = prefix.rsplit_once(' ') {
            paths.entry(parent).or_insert("");
            prefix = parent;
        }
    }
    let mut grammar = Grammar::default();
    grammar.offer("", CLIENT);
    grammar.offer("client", CLIENT);
    for (path, flags) in paths {
        let (parent, word) = path.rsplit_once(' ').unwrap_or(("", path));
        let command = path.split(' ').next().unwrap_or_default();
        if super::is_client(command) {
            if parent.is_empty() {
                grammar.offer("client", word);
                grammar.transitions.push(("client", word, path));
            }
            grammar.offer(path, CLIENT);
            grammar.offer(path, "--help -h");
        } else if command == "admin" {
            grammar.offer(path, "--socket= -o= --output= --help -h");
        } else if command == "config" {
            grammar.offer(path, "--help -h");
        }
        grammar.offer(path, flags);
        if word == "@" {
            grammar.transitions.push((parent, "*", path));
        } else if !word.is_empty() {
            grammar.offer(parent, word);
            grammar.transitions.push((parent, word, path));
        }
    }
    grammar.offer("/attached", "claude codex generic");
    grammar.offer("/output", "json table tsv none");
    grammar.offer("/create-output", "json table tsv");
    grammar
}

fn render(shell: Shell) -> String {
    let grammar = inventory();
    let flags: Vec<_> = grammar.takes_value.into_iter().collect();
    let mut script = match shell {
        Shell::Fish => FISH.replace("@flags@", &flags.join(" ")),
        Shell::Bash | Shell::Zsh => {
            let start = if matches!(shell, Shell::Bash) {
                BASH
            } else {
                ZSH
            };
            format!("{start}{}", SCAN.replace("@flags@", &flags.join("|")))
        }
    };
    for (from, word, to) in grammar.transitions {
        script.push_str(&match shell {
            Shell::Fish => {
                format!("            case '{from}:{word}'\n                set node '{to}'\n")
            }
            _ => format!("            '{from}:'{word}) node='{to}' ;;\n"),
        });
    }
    script.push_str(match shell {
        Shell::Fish => FISH_VALUES,
        _ => VALUES,
    });
    for (node, words) in grammar.candidates {
        let list = words.join(" ");
        script.push_str(&match shell {
            Shell::Fish => format!("        case '{node}'\n            printf '%s\\n' {list}\n"),
            Shell::Bash => format!("        '{node}') choices=({list}) ;;\n"),
            Shell::Zsh => format!("        '{node}') compadd -- {list} ;;\n"),
        });
    }
    script.push_str(match shell {
        Shell::Bash => BASH_END,
        Shell::Zsh => "    esac\n}\ncompdef _boopie boopie\n",
        Shell::Fish => "    end\nend\ncomplete -c boopie -f -a '(__boopie_complete)'\n",
    });
    script
}

const BASH: &str = r#"_boopie() {
    local node='' pending='' word choice cur="${COMP_WORDS[COMP_CWORD]}"
    local -a choices=() prior=("${COMP_WORDS[@]:1:COMP_CWORD-1}")
    COMPREPLY=()
    # Bash may split --option=value and leave '=' as the current word.
    if [[ $cur == = ]]; then prior+=(=); cur=''; fi
    for word in "${prior[@]}"; do
        if [[ -n $pending && $word == = ]]; then
            case "$node:$pending" in
                status:--output|services:--output|check:--output|secrets:--output|ssh-keys:--output|ssh-keys:-o) continue ;;
                ssh-agent:--socket) continue ;;
                request:--output|request:-o|request:--service|request:--tool|request:--for|request:--reason) continue ;;
                admin*:--output|admin*:--socket|admin*:--hours|admin*:--minutes|admin*:--scope) continue ;;
                config*:--output|config*:--config|update:--version|update:--key|update:--from) continue ;;
                *:--profile|*:--identity-file) continue ;;
                *) return 0 ;;
            esac
        fi
"#;
const BASH_END: &str = r#"    esac
    for choice in "${choices[@]}"; do
        if [[ $choice == "$cur"* ]]; then COMPREPLY+=("$choice"); fi
    done
}
complete -F _boopie boopie
"#;
const ZSH: &str = r#"_boopie() {
    emulate -L zsh
    local node='' pending='' word
    for word in "${(@)words[2,CURRENT-1]}"; do
"#;
const SCAN: &str = r#"        [[ $word == -- ]] && return 0
        if [[ -n $pending ]]; then pending=''; continue; fi
        case "$node:$word" in
            :--version|*:--help|*:-h) return 0 ;;
            :-*) node=client ;;
        esac
        case "$word" in
            @flags@) pending=$word; continue ;;
            -*) continue ;;
        esac
        case "$node:$word" in
"#;
const VALUES: &str = r#"        esac
    done
    case "$pending" in
        -o|--output)
            if [[ $node == 'admin sessions create' ]]; then node=/create-output; else node=/output; fi ;;
        --attached) node=/attached ;;
        ?*) return 0 ;;
    esac
    case "$node" in
"#;
const FISH: &str = r#"function __boopie_complete
    set -l node ''
    set -l pending ''
    set -l words (commandline -opc)
    for word in $words[2..-1]
        if test "$word" = --
            return
        end
        if test -n "$pending"
            set pending ''
            continue
        end
        switch "$node:$word"
            case ':--version' '*:--help' '*:-h'
                return
            case ':-*'
                set node client
        end
        switch "$word"
            case @flags@
                set pending "$word"
                continue
            case '-*'
                continue
        end
        switch "$node:$word"
"#;
const FISH_VALUES: &str = r#"        end
    end
    switch "$pending"
        case -o --output
            if test "$node" = 'admin sessions create'
                set node /create-output
            else
                set node /output
            end
        case --attached
            set node /attached
        case ''
        case '*'
            return
    end
    switch "$node"
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inventory_covers_both_help_screens_and_only_emits_safe_literals() {
        let grammar = inventory();
        let words: BTreeSet<_> = grammar.candidates.values().flatten().copied().collect();
        // Candidate lists are shell source, not just display strings.
        for word in &words {
            assert!(
                word.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'),
                "{word}"
            );
        }
        let main = super::super::USAGE;
        let admin = aac_broker::admin_cli::USAGE;
        let flag = regex::Regex::new(r"--[a-z][a-z0-9-]*|-o\b").expect("flag pattern");
        for help in [main, admin] {
            for name in flag.find_iter(help) {
                assert!(words.contains(name.as_str()), "missing {name:?}");
            }
        }
        for line in main
            .lines()
            .filter_map(|line| line.trim().strip_prefix("boopie "))
        {
            let name = line.split_whitespace().next().expect("command");
            assert!(grammar.candidates[""].contains(&name), "missing {name}");
        }
        for line in admin.lines().skip(2).take_while(|line| !line.is_empty()) {
            let mut fields = line.split_whitespace();
            let group = fields.next().expect("admin group");
            assert!(
                grammar.candidates["admin"].contains(&group),
                "missing {group}"
            );
            if group != "reload" {
                for verb in fields.next().expect("verb").split('|') {
                    assert!(
                        grammar.candidates[format!("admin {group}").as_str()].contains(&verb),
                        "missing {group} {verb}"
                    );
                }
            }
        }
    }
}
