use super::*;
use serde_json::json;
use std::io::Read;
use std::os::unix::net::{UnixDatagram, UnixStream};

const VALUE: &str = "write-value-sentinel";
const TOKEN: &str = "writer-token-sentinel";
const FIRST: &str = "00000000-0000-0000-0000-000000000002";
const SECOND: &str = "00000000-0000-0000-0000-000000000003";

fn redacted(bytes: &[u8]) {
    let text = String::from_utf8_lossy(bytes);
    assert!(!text.contains(VALUE) && !text.contains(TOKEN));
}

#[test]
fn secret_writer_uses_private_stdin_and_only_ships_change_metadata() {
    let mut lab = lab("writer");
    let dir = temp_dir("writer-config");
    let python = dir.join("fixture");
    write_private(
        &python,
        &format!(
            "#!/usr/bin/env python3\n{}",
            include_str!("store_fixture.py")
        ),
    );
    std::fs::set_permissions(&python, std::fs::Permissions::from_mode(0o700)).expect("executable");
    write_private(&dir.join("writer_token"), TOKEN);
    let uid = rustix::process::geteuid().as_raw();
    let mut settings = json!({
        "python": python, "organization":"00000000-0000-0000-0000-000000000001",
        "scopes":[{"scope":"", "uids":[uid], "names":["NEW","EXISTING","MISSING","DUP","SHARED","CHANGED","ECHO","PARTIAL"]},
                  {"scope":"build", "uids":[uid], "names":["EXISTING"],
                   "operators":["operator@example.com"], "max_age_days":{"EXISTING":3650}}]
    });
    write_private(&dir.join("writer.json"), &settings.to_string());
    let admin = lab.dir.join("run/operator.sock");
    let path = lab.dir.join("run/syslog.sock");
    let sink = UnixDatagram::bind(&path).expect("syslog");
    sink.set_read_timeout(Some(Duration::from_secs(5)))
        .expect("timeout");
    lab.env.extend([
        ("BOOPIE_ADMIN_SOCKET".into(), admin.display().to_string()),
        ("BOOPIE_SECRET_WRITER_DIR".into(), dir.display().to_string()),
        ("BOOPIE_BWS_PROJECT".into(), FIRST.into()),
        ("BOOPIE_BWS_PROJECTS".into(), format!("build={SECOND}")),
        (
            "BOOPIE_AUDIT_SYSLOG".into(),
            format!("unix:{}", path.display()),
        ),
    ]);
    let ages = lab.dir.join("state/secret-ages.json");
    let mut server = boopie(&[], &lab.env).spawn().expect("start");
    wait_for_socket(&admin, &mut server);
    // Exercise both parsers before the typed store path. Rejected inputs must
    // not escape in diagnostics, in the local audit or through syslog.
    let send = |socket: &Path, data: String| {
        let mut stream = UnixStream::connect(socket).expect("connect");
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        stream.write_all(data.as_bytes()).expect("send");
        let mut reply = String::new();
        stream.read_to_string(&mut reply).expect("reply");
        redacted(reply.as_bytes());
        reply
    };
    let malformed = json!({"op":"secret_change","change":{"action":TOKEN,"scope":VALUE,"name":VALUE,"value":VALUE}});
    assert!(send(&admin, format!("{malformed}\n")).contains("\"ok\":false"));
    let form = format!("action=set&name={VALUE}&scope={VALUE}&value={VALUE}&csrf={TOKEN}");
    let response = send(
        &lab.socket,
        format!(
            "POST /secret-changes HTTP/1.1\r\nHost: boopie.example.com\r\nOrigin: https://boopie.example.com\r\nSec-Fetch-Site: same-origin\r\nX-Approver-Email: operator@example.com\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{form}",
            form.len()
        ),
    );
    assert!(response.starts_with("HTTP/1.1 403 "));
    let invoke = |args: &str| {
        let mut cmd = boopie(&["admin", "secret"], &lab.env);
        cmd.args(args.split_whitespace());
        let mut child = cmd.stdin(Stdio::piped()).spawn().expect("cli");
        if !args.starts_with("delete") {
            writeln!(child.stdin.take().expect("pipe"), "{VALUE}").expect("input");
        }
        let out = child.wait_with_output().expect("result");
        redacted(&out.stdout);
        redacted(&out.stderr);
        out.status.code()
    };
    for args in [
        "set NEW",
        "rotate EXISTING",
        "rotate EXISTING --scope build",
        "delete EXISTING",
    ] {
        assert_eq!(invoke(args), Some(0), "{args}");
    }
    for args in [
        "rotate EXISTING --scope unknown",
        "set EXISTING",
        "rotate MISSING",
        "delete DUP",
        "rotate SHARED",
        "delete CHANGED",
    ] {
        assert_eq!(invoke(args), Some(2), "{args}");
    }
    for args in ["set ECHO", "delete PARTIAL"] {
        assert_eq!(invoke(args), Some(1), "{args}");
    }
    let page = send(
        &lab.socket,
        concat!(
            "GET / HTTP/1.1\r\nHost: boopie.example.com\r\n",
            "X-Approver-Email: operator@example.com\r\nConnection: close\r\n\r\n"
        )
        .into(),
    );
    assert!(page.contains("<td>0</td><td>3650</td><td>Not due</td>"));
    let metadata = std::fs::read_to_string(&ages).expect("ages");
    redacted(metadata.as_bytes());
    for hidden in [FIRST, SECOND, "build", "NEW", "EXISTING"] {
        assert!(!metadata.contains(hidden));
    }
    let records: serde_json::Value = serde_json::from_str(&metadata).expect("saved metadata");
    // NEW and the scoped EXISTING remain; deleting the default must not erase both.
    assert_eq!(records.as_object().expect("records").len(), 2);
    let mut shipped = String::new();
    for _ in 0..32 {
        let mut data = [0; 4096];
        let n = sink.recv(&mut data).expect("audit datagram");
        redacted(&data[..n]);
        let message = std::str::from_utf8(&data[..n]).expect("syslog");
        shipped.push_str(&message[message.find('{').expect("JSON payload")..]);
        if shipped.matches("secret_change_outcome").count() == 6 {
            break;
        }
    }
    let logs = stop(server);
    redacted(&logs.stdout);
    redacted(&logs.stderr);
    let local = std::fs::read_to_string(lab.dir.join("state/audit.log")).expect("local log");
    for log in [local, shipped] {
        redacted(log.as_bytes());
        assert_eq!(log.matches("secret_change_refused").count(), 8);
        for reason in ["csrf", "invalid_payload", "unknown_scope", "recheck"] {
            assert_eq!(log.matches(&format!("\"reason\":\"{reason}\"")).count(), 1);
        }
        assert_eq!(log.matches("secret_change_intent").count(), 6);
        assert_eq!(log.matches("\"outcome\":\"applied\"").count(), 4);
        assert_eq!(log.matches("\"outcome\":\"uncertain\"").count(), 2);
    }
    // Malformed metadata must neither leak into diagnostics nor be replaced
    // by the next store operation. Test it separately from normal persistence.
    write_private(&ages, &format!("{VALUE}{TOKEN}"));
    std::fs::remove_file(&admin).expect("remove stopped operator socket");
    std::fs::remove_file(&lab.socket).expect("remove stopped web socket");
    let mut server = boopie(&[], &lab.env).spawn().expect("restart");
    wait_for_socket(&admin, &mut server);
    assert_eq!(invoke("rotate EXISTING"), Some(0));
    let logs = stop(server);
    redacted(&logs.stdout);
    redacted(&logs.stderr);
    assert!(String::from_utf8_lossy(&logs.stderr).contains("cannot load secret-ages.json"));
    assert_eq!(
        std::fs::read_to_string(&ages).expect("preserved"),
        format!("{VALUE}{TOKEN}\n")
    );
    // Invalid settings cannot silently enable ungated writes or alias one project twice.
    for bad in [
        json!({"scope":"", "uids":[uid], "names":["KEY"]}),
        json!({"scope":"build", "uids":[uid],"names":["KEY"],"approvers":[]}),
        json!({"scope":"build", "names":["KEY"]}),
        json!({"scope":"build", "uids":[uid]}),
        json!({"scope":"build", "uids":[uid],"names":[]}),
        json!({"scope":"build", "uids":[uid],"names":["*"]}),
        json!({"scope":"build", "uids":[uid],"names":["KEY","KEY"]}),
        json!({"scope":"build", "uids":[uid],"names":["KEY"],"max_age_days":{(TOKEN):1}}),
        json!({"scope":"build", "uids":[uid],"names":["KEY"],"max_age_days":{"KEY":VALUE}}),
    ] {
        settings["scopes"][1] = bad;
        write_private(&dir.join("writer.json"), &settings.to_string());
        let out = boopie(&[], &lab.env).output().expect("bad configuration");
        assert!(!out.status.success());
        redacted(&out.stderr);
    }
    std::fs::remove_dir_all(dir).expect("remove private fixture");
    std::fs::remove_dir_all(lab.dir).expect("cleanup");
}
