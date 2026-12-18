use std::collections::HashSet;

use serde::{Deserialize, Serialize};

use super::{Charge, Limits, Meter};
use crate::console::sessions::{self, Session, SessionStore};
use crate::console::{ForwardNow, TrustConfig};
use crate::secrets::valid_name;
use crate::util::unix_now;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum State {
    Ready,
    Pending,
    Exhausted,
    Unknown,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::console) struct Budget {
    limits: Limits,
    tokens: u64,
    picos: u128,
    warned: bool,
    state: State,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::console) struct Shared {
    vault: String,
    service: String,
    reset: u64,
    #[serde(default)]
    recover: u64,
    budget: Budget,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Alert {
    Warning,
    Cap,
    Unknown,
}

#[derive(Default)]
pub(super) struct Outcome {
    pub session: Option<Alert>,
    pub shared: Option<Alert>,
    pub stopped: bool,
}

impl Budget {
    pub(in crate::console) fn new(limits: Limits) -> Self {
        Self {
            limits,
            tokens: 0,
            picos: 0,
            warned: false,
            state: State::Ready,
        }
    }

    fn reached(&self, percent: u128) -> bool {
        self.limits.tokens.is_some_and(|n| {
            u128::from(self.tokens) >= (u128::from(n.get()) * percent).div_ceil(100)
        }) || self
            .limits
            .cost_micros
            .is_some_and(|n| self.picos >= u128::from(n.get()) * 10_000 * percent)
    }

    pub(in crate::console) fn validate(&self) -> Result<(), String> {
        if self.limits.empty()
            || self.reached(100) != (self.state == State::Exhausted)
            || self.warned != self.reached(80)
        {
            return Err("invalid spend state".into());
        }
        Ok(())
    }

    fn settle(&mut self, charge: Option<Charge>) -> Option<Alert> {
        let totals = charge.and_then(|c| {
            // Check the actual reserved limits, not the vault's current
            // defaults: a session can retain a cost cap across reloads.
            let picos = match c.picos {
                Some(cost) => self.picos.checked_add(cost)?,
                None if self.limits.cost_micros.is_none() => self.picos,
                None => return None,
            };
            Some((self.tokens.checked_add(c.tokens)?, picos))
        });
        let Some((tokens, picos)) = totals else {
            self.state = State::Unknown;
            return Some(Alert::Unknown);
        };
        self.tokens = tokens;
        self.picos = picos;
        self.state = State::Ready;
        if self.reached(100) {
            self.warned = true;
            self.state = State::Exhausted;
            Some(Alert::Cap)
        } else if !self.warned && self.reached(80) {
            self.warned = true;
            Some(Alert::Warning)
        } else {
            None
        }
    }
}

impl Shared {
    fn matches(&self, vault: &str, service: &str) -> bool {
        self.vault == vault && self.service == service
    }

    pub(in crate::console) fn validate(rows: &[Self]) -> Result<(), String> {
        let mut keys = HashSet::new();
        for row in rows {
            if !valid_name(&row.vault)
                || !valid_name(&row.service)
                || !keys.insert((&row.vault, &row.service))
            {
                return Err("invalid shared spend scope".into());
            }
            row.budget.validate()?;
        }
        Ok(())
    }

    // Never replace a live ledger with a snapshot. On a fresh host keep
    // totals but require an explicit reset: later charges may be missing.
    pub(in crate::console) fn restore(rows: &mut Vec<Self>, backup: Vec<Self>) {
        for mut row in backup {
            if !rows.iter().any(|r| r.matches(&row.vault, &row.service)) {
                if row.budget.state != State::Exhausted {
                    row.budget.state = State::Unknown;
                }
                rows.push(row);
            }
        }
    }

    pub(in crate::console) fn reconcile(
        rows: &mut Vec<Self>,
        sessions: &mut [Session],
        config: &TrustConfig,
        startup: bool,
    ) -> Result<(), String> {
        for session in sessions {
            let vault = config.vault(&session.vault);
            if !session.stopped && session.spend.is_none() {
                session.spend = vault.and_then(|v| v.session_spend).map(Budget::new);
            }
            if let Some(budget) = &mut session.spend {
                if startup && budget.state == State::Pending {
                    budget.state = State::Unknown;
                }
                if !session.stopped && matches!(budget.state, State::Unknown | State::Exhausted) {
                    sessions::stop(session, unix_now())?;
                }
            }
        }
        if startup {
            for row in rows.iter_mut().filter(|r| r.budget.state == State::Pending) {
                row.budget.state = State::Unknown;
            }
        }
        for vault in &config.vaults {
            for service in &vault.services {
                let Some(Meter {
                    shared: Some(limits),
                    reset,
                    recover,
                    ..
                }) = service.spend
                else {
                    continue;
                };
                let fresh = || Self {
                    vault: vault.name.clone(),
                    service: service.name.clone(),
                    reset,
                    recover,
                    budget: Budget::new(limits),
                };
                match rows.iter_mut().find(|r| r.matches(&vault.name, &service.name)) {
                    None => rows.push(fresh()),
                    Some(row) if reset > row.reset && row.budget.state != State::Pending => *row = fresh(),
                    Some(row) if reset == row.reset && limits == row.budget.limits => {
                        // Acknowledgement is single-use. Never pre-authorize a future
                        // unknown result, revive an exhausted cap or forgive a live call.
                        if recover != row.recover {
                            if recover < row.recover || row.budget.state != State::Unknown {
                                return Err("shared spend: increase recover only for an unknown budget".into());
                            }
                            row.recover = recover;
                            row.budget.state = State::Ready;
                        }
                    }
                    Some(_) => return Err("shared spend: increase reset after all calls settle to change limits or clear totals".into()),
                }
            }
        }
        Ok(())
    }
}

impl SessionStore {
    pub(in crate::console) fn spend_available(
        &self,
        session: &Session,
        service: &str,
        meter: Meter,
    ) -> bool {
        let personal = session.spend.as_ref();
        let session_ok = personal.is_none_or(|b| {
            b.state == State::Ready
                && (b.limits.cost_micros.is_none() || meter.input_micros_per_million.is_some())
        });
        let shared_ok = meter.shared.is_none_or(|limits| {
            self.shared_spend.iter().any(|r| {
                r.matches(&session.vault, service)
                    && r.reset == meter.reset
                    && r.budget.limits == limits
                    && r.budget.state == State::Ready
            })
        });
        session_ok && shared_ok && (personal.is_some() || meter.shared.is_some())
    }

    // Called only at final dispatch under the console lock. The caller
    // already checked the exact scopes; persist before releasing that lock.
    pub(in crate::console) fn reserve_spend(
        &mut self,
        call: &ForwardNow,
        meter: Meter,
    ) -> Result<bool, String> {
        let mut sessions = self.list().to_vec();
        let mut shared = self.shared_spend.clone();
        let session = sessions
            .iter_mut()
            .find(|s| s.id == call.session_id)
            .ok_or("session ended")?;
        let personal = session.spend.is_some();
        if let Some(budget) = &mut session.spend {
            budget.state = State::Pending;
        }
        if meter.shared.is_some() {
            let row = shared
                .iter_mut()
                .find(|r| r.matches(&call.vault, &call.injection.service))
                .ok_or("missing shared budget")?;
            row.budget.state = State::Pending;
        }
        self.replace_spend(sessions, shared)?;
        Ok(personal)
    }

    pub(super) fn settle_spend(
        &mut self,
        call: &ForwardNow,
        meter: Meter,
        personal: bool,
        charge: Option<Charge>,
    ) -> Result<Outcome, String> {
        let mut sessions = self.list().to_vec();
        let mut shared = self.shared_spend.clone();
        let mut outcome = Outcome::default();
        if meter.shared.is_some() {
            let row = shared
                .iter_mut()
                .find(|r| {
                    r.matches(&call.vault, &call.injection.service)
                        && r.reset == meter.reset
                        && r.budget.state == State::Pending
                })
                .ok_or("missing spend reservation")?;
            outcome.shared = row.budget.settle(charge);
        }
        // A machine may have been revoked and its session removed in flight.
        if let Some(session) = sessions.iter_mut().find(|s| s.id == call.session_id) {
            if personal {
                let budget = session
                    .spend
                    .as_mut()
                    .filter(|b| b.state == State::Pending)
                    .ok_or("missing session budget")?;
                outcome.session = budget.settle(charge);
            }
            if !session.stopped
                && [outcome.session, outcome.shared]
                    .into_iter()
                    .flatten()
                    .any(|a| a != Alert::Warning)
            {
                sessions::stop(session, unix_now())?;
                outcome.stopped = true;
            }
        }
        self.replace_spend(sessions, shared)?;
        Ok(outcome)
    }
}
