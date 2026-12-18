use super::*;
use crate::testutil::{temp_dir, write_private};
use serde_json::json;
use webauthn_authenticator_rs::{AuthenticatorBackendHashedClientData, softpasskey::SoftPasskey};

const ORIGIN: &str = "https://approvals.example.com";
const OWNER: &str = "approver";

pub(crate) struct Phone {
    origin: String,
    device: SoftPasskey,
}

fn attribute<'a>(html: &'a str, marker: &str) -> &'a str {
    html.split_once(marker)
        .expect("attribute")
        .1
        .split_once('"')
        .expect("end")
        .0
}

fn options<T: serde::de::DeserializeOwned>(html: &str) -> T {
    let json = attribute(html, "data-options=\"")
        .replace("&quot;", "\"")
        .replace("&amp;", "&");
    serde_json::from_str(&json).expect("browser options")
}

pub(crate) fn csrf(html: &str) -> &str {
    attribute(html, "name=\"csrf\" value=\"")
}

pub(crate) fn body(csrf: &str, credential: &impl Serialize) -> String {
    serde_urlencoded::to_string([
        ("csrf", csrf),
        (
            "assertion",
            &serde_json::to_string(credential).expect("json"),
        ),
    ])
    .expect("form")
}

impl Phone {
    pub fn new(origin: &str) -> Self {
        Self {
            origin: origin.into(),
            device: SoftPasskey::new(true),
        }
    }

    // Sign the same clientData bytes a browser uses (origin without a trailing slash).
    fn client_data(&self, kind: &str, challenge: &[u8]) -> Vec<u8> {
        json!({"type":kind, "challenge":URL_SAFE_NO_PAD.encode(challenge), "origin":self.origin, "crossOrigin":false}).to_string().into_bytes()
    }

    pub fn register(&mut self, html: &str) -> String {
        let options = options::<CreationChallengeResponse>(html).public_key;
        let client = self.client_data("webauthn.create", &options.challenge);
        let mut response = self
            .device
            .perform_register(Sha256::digest(&client).to_vec(), options, 60000)
            .expect("register");
        response.response.client_data_json = client;
        body(csrf(html), &response)
    }

    pub fn sign(&mut self, html: &str) -> PublicKeyCredential {
        let options = options::<RequestChallengeResponse>(html).public_key;
        let client = self.client_data("webauthn.get", &options.challenge);
        let mut response = self
            .device
            .perform_auth(Sha256::digest(&client).to_vec(), options, 60000)
            .expect("sign");
        response.response.client_data_json = client;
        response
    }

    pub fn vote(&mut self, html: &str) -> String {
        body(csrf(html), &self.sign(html))
    }
}

pub(crate) fn install<const N: usize>(state: &Path, origin: &str, owners: [&str; N]) -> [Phone; N] {
    let dir = safe_file::open_dir(state).expect("state");
    safe_file::ensure_private_dir(&dir, "passkeys").expect("private dir");
    let dir = state.join("passkeys");
    let keys = Passkeys::open(state, origin)
        .expect("open")
        .expect("registration");
    let mut records = Vec::new();
    let phones = owners.map(|owner| {
        let mut phone = Phone::new(origin);
        let user = Approver {
            email: owner.into(),
            form_content_type: true,
        };
        let html = keys.enrollment(&user, None).expect("options");
        let body = phone.register(&html);
        let confirmed = keys
            .enrollment(&user, Some(body.as_bytes()))
            .expect("registration");
        assert!(keys.enrollment(&user, Some(body.as_bytes())).is_none());
        let candidate = std::fs::read(dir.join("candidate.json")).expect("candidate");
        assert!(confirmed.contains(&hex::encode(Sha256::digest(&candidate))));
        assert!(
            StepUp::default()
                .form(Some(&keys), owner, "csrf", "/approve", TTL)
                .is_none()
        );
        records.push(serde_json::from_slice::<Record>(&candidate).expect("record"));
        phone
    });
    write_private(
        &dir.join("trusted.json"),
        &serde_json::to_vec(&records).expect("records"),
    );
    phones
}

#[test]
fn passkey_ceremonies_are_one_shot_scoped_and_require_verified_signatures() {
    let state = temp_dir("step-up");
    let [mut phone] = install(&state, ORIGIN, [OWNER]);
    let keys = Passkeys::open(&state, ORIGIN).expect("open");
    let mut step = StepUp::default();
    for case in [
        "wrong request",
        "wrong voter",
        "wrong origin",
        "wrong RP",
        "no UV",
        "no UP",
        "wrong handle",
        "bad signature",
        "expired",
        "ok",
        "revoked",
    ] {
        let html = step
            .form(keys.as_ref(), "APPROVER", case, "/approve", TTL)
            .expect("form");
        assert!(html.contains("&quot;userVerification&quot;:&quot;required&quot;"));
        let mut assertion = phone.sign(&html);
        let mut other = StepUp::default();
        let mut voter = OWNER;
        match case {
            "wrong request" => {
                other
                    .form(keys.as_ref(), OWNER, case, "/approve", TTL)
                    .expect("other");
                std::mem::swap(&mut step, &mut other);
            }
            "wrong voter" => voter = "other",
            "wrong origin" => {
                phone.origin = format!("{ORIGIN}:8443");
                assertion = phone.sign(&html);
                phone.origin = ORIGIN.into();
            }
            "wrong RP" => {
                assertion = phone.sign(&html.replace("approvals.example.com", "example.com"))
            }
            "no UV" => assertion = phone.sign(&html.replace("required", "preferred")),
            "no UP" => assertion.response.authenticator_data[32] &= !1,
            "wrong handle" => assertion.response.user_handle = Some(vec![0; 16]),
            "bad signature" => assertion.response.signature[0] ^= 1,
            "expired" => step.challenges.0.back_mut().expect("entry").expires = Instant::now(),
            "revoked" => std::fs::remove_file(state.join("passkeys/trusted.json")).expect("revoke"),
            _ => (),
        }
        let assertion = serde_json::to_string(&assertion).expect("assertion");
        let answer = || {
            Some(Answer {
                csrf: case,
                assertion: &assertion,
            })
        };
        assert_eq!(
            step.verify(keys.as_ref(), voter, answer()).is_some(),
            case == "ok",
            "{case}"
        );
        assert!(step.verify(keys.as_ref(), OWNER, answer()).is_none());
    }
}

#[test]
fn passkey_trust_rejects_wrong_origin_duplicate_ownership_and_unsafe_files() {
    let state = temp_dir("step-up");
    install(&state, ORIGIN, [OWNER, "other"]);
    let path = state.join("passkeys/trusted.json");
    assert!(Passkeys::open(&state, "https://example.com").is_err());
    let mut records: Vec<Record> =
        serde_json::from_slice(&std::fs::read(&path).expect("read")).expect("records");
    records[1].key = records[0].key.clone();
    write_private(&path, &serde_json::to_vec(&records).expect("records"));
    assert!(Passkeys::open(&state, ORIGIN).is_err());
    std::fs::remove_file(&path).expect("remove");
    std::os::unix::fs::symlink("candidate.json", &path).expect("symlink");
    assert!(Passkeys::open(&state, ORIGIN).is_err());
}
