//! Covenants of the bridge: its N/N multisig configurations, current and past.

use bitcoin::{
    ScriptBuf,
    secp256k1::{SECP256K1, XOnlyPublicKey},
};
use serde::{Deserialize, Serialize};
use ssz::{Decode as SszDecode, DecodeError, Encode as SszEncode};
use ssz_derive::{Decode, Encode};
use strata_asm_bridge_types::OperatorBitmap;
#[cfg(test)]
use strata_btc_types::BitcoinXOnlyPublicKey;
use thiserror::Error;

/// Builds the P2TR script that only the N/N key `agg_key` can spend: key path only, no script path.
pub fn build_nn_only_script(agg_key: XOnlyPublicKey) -> ScriptBuf {
    ScriptBuf::new_p2tr(SECP256K1, agg_key, None)
}

/// Script that locks a covenant's deposits, restricted to P2TR.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "ScriptBuf")]
pub(crate) struct CovenantScript(ScriptBuf);

/// Error returned when a [`CovenantScript`] is built from a script that is not P2TR.
#[derive(Debug, Error)]
#[error("covenant script must be P2TR")]
pub(crate) struct NotP2trScript;

impl CovenantScript {
    /// Builds the key-path-only script for `agg_key`.
    pub(crate) fn from_agg_key(agg_key: XOnlyPublicKey) -> Self {
        Self(build_nn_only_script(agg_key))
    }
}

impl TryFrom<ScriptBuf> for CovenantScript {
    type Error = NotP2trScript;

    fn try_from(script: ScriptBuf) -> Result<Self, Self::Error> {
        if script.is_p2tr() {
            Ok(Self(script))
        } else {
            Err(NotP2trScript)
        }
    }
}

// The length is fixed, but existing state encodes the script as a variable-length list.
impl SszEncode for CovenantScript {
    fn is_ssz_fixed_len() -> bool {
        false
    }

    fn ssz_append(&self, buf: &mut Vec<u8>) {
        buf.extend_from_slice(self.0.as_bytes());
    }

    fn ssz_bytes_len(&self) -> usize {
        self.0.len()
    }
}

impl SszDecode for CovenantScript {
    fn is_ssz_fixed_len() -> bool {
        false
    }

    fn from_ssz_bytes(bytes: &[u8]) -> Result<Self, DecodeError> {
        Self::try_from(ScriptBuf::from(bytes.to_vec()))
            .map_err(|err| DecodeError::BytesInvalid(err.to_string()))
    }
}

/// Position of a [`Covenant`] within [`CovenantHistory`].
///
/// The history is append-only, so the position never changes. Deposits store it to identify
/// their covenant without copying the operator bitmap.
///
/// This is not the bridge node's `CovenantId`, which identifies a covenant by its aggregated key
/// and activation height.
pub type CovenantIdx = u32;

/// A covenant of the bridge: one N/N multisig configuration, current or past.
///
/// # Coherence Invariant
///
/// `script` **MUST** be the key-path-only P2TR derived from the MuSig2 aggregation of exactly the
/// operators set in `operators`. Validation relies on both fields describing the same operator set.
///
/// The constructor cannot check this, since it does not have the operator public keys.
/// `OperatorTable::record_covenant`, the only production caller, derives the script from the same
/// bitmap it stores.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, Encode, Decode)]
pub struct Covenant {
    /// Key-path-only P2TR script (no merkle root) for the aggregated key of `operators`.
    script: CovenantScript,

    /// Operators that were active when `script` was current.
    operators: OperatorBitmap,
}

impl Covenant {
    /// Pairs a `script` with its active `operators`, without validation.
    ///
    /// The caller **MUST** uphold the coherence invariant documented on [`Covenant`].
    pub(crate) fn new(script: CovenantScript, operators: OperatorBitmap) -> Self {
        Self { script, operators }
    }

    /// Returns the key-path-only P2TR script for this configuration.
    pub fn script(&self) -> &ScriptBuf {
        &self.script.0
    }

    /// Returns the bitmap of operators that were active in this configuration.
    pub fn operators(&self) -> &OperatorBitmap {
        &self.operators
    }
}

/// Append-only history of the bridge's covenants, oldest first.
///
/// The last entry is the current operator set. Entries are **never removed or reordered**, because
/// deposits refer to them by position (see [`CovenantIdx`]).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, Encode, Decode)]
pub struct CovenantHistory {
    covenants: Vec<Covenant>,
}

impl CovenantHistory {
    /// Creates an empty history. Only used during bootstrap, before the first set is recorded.
    pub(crate) fn new_empty() -> Self {
        Self {
            covenants: Vec::new(),
        }
    }

    /// Appends a configuration and returns its stable index.
    pub(crate) fn push(&mut self, entry: Covenant) -> CovenantIdx {
        self.covenants.push(entry);
        (self.covenants.len() - 1) as CovenantIdx
    }

    /// Returns the configuration at `idx`, or `None` if it is out of range.
    pub fn get(&self, idx: CovenantIdx) -> Option<&Covenant> {
        self.covenants.get(idx as usize)
    }

    /// Returns the index of the current (most recent) configuration.
    ///
    /// # Panics
    ///
    /// Panics if the history is empty, which can only happen before bootstrap completes.
    pub fn current_idx(&self) -> CovenantIdx {
        assert!(
            !self.covenants.is_empty(),
            "covenant history should never be empty"
        );
        (self.covenants.len() - 1) as CovenantIdx
    }

    /// Returns the current (most recent) configuration.
    ///
    /// # Panics
    ///
    /// Panics if the history is empty, which can only happen before bootstrap completes.
    pub fn current(&self) -> &Covenant {
        self.covenants
            .last()
            .expect("covenant history should never be empty")
    }

    /// Returns an iterator over all configurations in chronological order.
    pub fn iter(&self) -> impl Iterator<Item = &Covenant> {
        self.covenants.iter()
    }
}

#[cfg(test)]
impl CovenantHistory {
    /// Builds a history with a single configuration holding `operators` (index 0).
    ///
    /// The script is derived from a placeholder key, since tests resolving a notary set only care
    /// about the recorded operator bitmap.
    pub(crate) fn single_for_test(operators: OperatorBitmap) -> Self {
        let placeholder_agg_key = BitcoinXOnlyPublicKey::new([1u8; 32].into()).unwrap();
        let mut history = Self::new_empty();
        history.push(Covenant::new(
            CovenantScript::from_agg_key(placeholder_agg_key.to_xonly_public_key()),
            operators,
        ));
        history
    }
}

#[cfg(test)]
mod tests {
    use bitcoin::hex::DisplayHex;
    use serde_json::{from_value, json, to_value};

    use super::*;

    /// Builds a covenant from a fixed script, with operators 0 and 2 of 3 active.
    fn create_fixed_covenant() -> Covenant {
        let script = ScriptBuf::from_hex(
            "5120590820c9e669a3366582c39d4e77da7123479f48ac0bd6e41bfaf2a47aeffdc3",
        )
        .unwrap();
        let mut operators = OperatorBitmap::new_empty();
        for (idx, active) in [(0, true), (1, false), (2, true)] {
            operators.try_set(idx, active).unwrap();
        }
        Covenant::new(CovenantScript::try_from(script).unwrap(), operators)
    }

    /// Pins the consensus encoding of a covenant. The script is a variable-length byte list, even
    /// though it is always 34 bytes long.
    #[test]
    fn test_covenant_ssz_layout() {
        let covenant = create_fixed_covenant();
        let bytes = covenant.as_ssz_bytes();

        let expected = concat!(
            // Offsets of the script and the operator bitmap.
            "08000000",
            "2a000000",
            // Script.
            "5120590820c9e669a3366582c39d4e77da7123479f48ac0bd6e41bfaf2a47aeffdc3",
            // Bitmap: length, offset of the bytes, bytes.
            "03000000",
            "08000000",
            "05",
        );
        assert_eq!(bytes.to_lower_hex_string(), expected);
        assert_eq!(Covenant::from_ssz_bytes(&bytes).unwrap(), covenant);
    }

    #[test]
    fn test_covenant_json() {
        let covenant = create_fixed_covenant();
        let expected = json!({
            "script": "5120590820c9e669a3366582c39d4e77da7123479f48ac0bd6e41bfaf2a47aeffdc3",
            "operators": {"len": 3, "active": [0, 2]},
        });

        assert_eq!(to_value(&covenant).unwrap(), expected);
        assert_eq!(from_value::<Covenant>(expected).unwrap(), covenant);
    }

    #[test]
    fn test_covenant_script_rejects_non_p2tr() {
        let p2wsh = ScriptBuf::new_p2wsh(&ScriptBuf::new().wscript_hash());

        assert!(CovenantScript::try_from(p2wsh.clone()).is_err());
        assert!(CovenantScript::from_ssz_bytes(p2wsh.as_bytes()).is_err());
        assert!(from_value::<CovenantScript>(to_value(&p2wsh).unwrap()).is_err());
    }
}
