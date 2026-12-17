//! How a credential may use something. The console and `boopie run` share
//! these three words: `always`, `approval`, and `never`.

use serde::{Deserialize, Serialize};

/// `always` needs no approval. `approval` waits for a person. `never` denies,
/// and a later grant cannot loosen it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Permission {
    Always,
    Approval,
    Never,
}

impl Permission {
    /// Never is stricter than approval, which is stricter than always.
    pub fn stricter(self, other: Self) -> Self {
        match (self, other) {
            (Self::Never, _) | (_, Self::Never) => Self::Never,
            (Self::Approval, _) | (_, Self::Approval) => Self::Approval,
            (Self::Always, Self::Always) => Self::Always,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Always => "Always allow",
            Self::Approval => "Needs approval",
            Self::Never => "Never",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Permission;

    #[test]
    fn never_wins_and_the_words_round_trip() {
        assert_eq!(
            Permission::Always.stricter(Permission::Approval),
            Permission::Approval
        );
        assert_eq!(
            Permission::Approval.stricter(Permission::Never),
            Permission::Never
        );
        assert_eq!(
            Permission::Always.stricter(Permission::Always),
            Permission::Always
        );
        assert_eq!(Permission::Never.label(), "Never");
        let json = serde_json::to_string(&Permission::Always).expect("encode");
        assert_eq!(json, "\"always\"");
        let back: Permission = serde_json::from_str("\"approval\"").expect("decode");
        assert_eq!(back, Permission::Approval);
    }
}
