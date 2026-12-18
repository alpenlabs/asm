use std::{fs, num::NonZero};

use bitcoin::{
    Address, Amount, FeeRate, Network, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut,
    Witness, absolute::LockTime, key::Parity, secp256k1::SecretKey, transaction::Version,
};
use bitcoind_async_client::traits::Reader;
use clap::{Parser, error::ErrorKind};
use serde_json::{Value, json};
use strata_asm_admin_threshold_sig::{IndexedSignature, SignatureSet, ThresholdConfigUpdate};
use strata_asm_admin_types::{Role, UpdateTxType};
use strata_asm_proto_admin_txs::{
    actions::{
        CancelAction, MultisigAction, UpdateAction,
        updates::{AlpenAdminMultisigUpdate, AsmStfVkUpdate, OperatorSetUpdate},
    },
    signing_message::SigningMessage,
};
use strata_l1_txfmt::MagicBytes;
use strata_predicate::PredicateKey;
use strata_test_utils_btcio::{get_bitcoind_and_client, mine_blocks};

use super::*;

const MAGIC: MagicBytes = MagicBytes::new(*b"ALPN");

const TESTNET_PARAMS: &str = include_str!("../../../crates/params/envs/testnet.json");

fn keys() -> [SecretKey; 3] {
    [1u8, 2, 3].map(|b| SecretKey::from_slice(&[b; 32]).expect("valid key"))
}

fn address(key: &SecretKey, network: Network) -> String {
    P2wpkhAddress::from_pubkey(&PublicKey::from_secret_key(SECP256K1, key))
        .to_address(network)
        .to_string()
}

fn asm_stf_vk_action() -> MultisigAction {
    MultisigAction::Update(UpdateAction::AsmStfVk(AsmStfVkUpdate::new(
        PredicateKey::always_accept(),
    )))
}

/// Signs `action` with each `(index, key)` and formats the result as `--signature` values.
fn signatures(
    action: &MultisigAction,
    seq_no: u64,
    network: Network,
    signers: &[(u8, &SecretKey)],
) -> Vec<String> {
    let message = SigningMessage::for_action(action, seq_no, network);
    signers
        .iter()
        .map(|(index, key)| format!("{index}:{}", encode_signature(&message.sign(key))))
        .collect()
}

/// `--network --magic --signer.. --threshold` for a 2-of-3 set of [`keys`].
fn explicit_authority(network: Network) -> Vec<String> {
    let mut args = vec![
        "--network".to_owned(),
        network.to_string(),
        "--magic".to_owned(),
        "ALPN".to_owned(),
        "--threshold".to_owned(),
        "2".to_owned(),
    ];
    for key in &keys() {
        args.extend(["--signer".to_owned(), address(key, network)]);
    }
    args
}

/// Parses `verify` with `authority` and `signatures` for an ASM STF update at `seq_no` 4.
fn run_verify(authority: Vec<String>, signatures: Vec<String>) -> anyhow::Result<()> {
    let mut args = vec!["asm-admin".to_owned(), "verify".to_owned()];
    args.extend(authority);
    args.extend(["--seq-no".to_owned(), "4".to_owned()]);
    for signature in signatures {
        args.extend(["--signature".to_owned(), signature]);
    }
    args.extend(["asm-stf-vk", "--predicate", "AlwaysAccept"].map(str::to_owned));
    let Command::Verify(args) = Cli::try_parse_from(args)?.command else {
        panic!("parsed a verify command");
    };
    verify(args)
}

#[test]
fn cancel_names_the_queued_update() {
    let cli = Cli::try_parse_from([
        "asm-admin",
        "message",
        "--network",
        "signet",
        "--seq-no",
        "4",
        "cancel",
        "--id",
        "3",
        "asm-stf-vk",
        "--predicate",
        "AlwaysAccept",
    ])
    .unwrap();
    let Command::Message(args) = cli.command else {
        panic!("parsed a message command");
    };

    let action = args.action.into_action(Network::Signet).unwrap();

    let MultisigAction::Update(update) = asm_stf_vk_action() else {
        unreachable!()
    };
    assert_eq!(action, MultisigAction::Cancel(CancelAction::new(3, update)));
}

#[test]
fn safe_harbor_from_another_network_is_rejected() {
    let (key, _) = keys()[0].x_only_public_key(SECP256K1);
    let mainnet = Address::p2tr(SECP256K1, key, None, Network::Bitcoin).to_string();
    let cli = Cli::try_parse_from([
        "asm-admin",
        "message",
        "--network",
        "signet",
        "--seq-no",
        "1",
        "safe-harbor",
        "--address",
        &mainnet,
    ])
    .unwrap();
    let Command::Message(args) = cli.command else {
        panic!("parsed a message command");
    };

    assert!(args.action.into_action(Network::Signet).is_err());
}

#[test]
fn malformed_predicate_is_rejected() {
    // A valid `Sp1Groth16` condition is a full verifying key, not four bytes.
    for update in ["asm-stf-vk", "ol-stf-vk", "ee-stf-vk"] {
        let cli = Cli::try_parse_from([
            "asm-admin",
            "message",
            "--network",
            "signet",
            "--seq-no",
            "1",
            update,
            "--predicate",
            "Sp1Groth16:deadbeef",
        ])
        .unwrap();
        let Command::Message(args) = cli.command else {
            panic!("parsed a message command");
        };

        let err = args.action.into_action(Network::Signet).unwrap_err();
        assert!(
            format!("{err:#}").contains("malformed predicate condition"),
            "{update}: {err:#}"
        );
    }
}

/// Parses a `message` command for `action_args` on signet.
fn parse_action(action_args: &[&str]) -> Result<MultisigAction, clap::Error> {
    let mut args = vec![
        "asm-admin",
        "message",
        "--network",
        "signet",
        "--seq-no",
        "1",
    ];
    args.extend(action_args);
    let Command::Message(args) = Cli::try_parse_from(args)?.command else {
        panic!("parsed a message command");
    };
    Ok(args.action.into_action(Network::Signet).unwrap())
}

/// An operator key with even parity, as the params file writes it and as x-only hex.
fn operator_key() -> (PublicKey, String, String) {
    let key = PublicKey::from_secret_key(SECP256K1, &keys()[0]);
    let key = if key.x_only_public_key().1 == Parity::Odd {
        key.negate(SECP256K1)
    } else {
        key
    };
    let x_only = key.x_only_public_key().0.to_string();
    (key, key.to_string(), x_only)
}

#[test]
fn operator_set_takes_compressed_and_x_only_keys() {
    let (key, compressed, x_only) = operator_key();

    let action = parse_action(&[
        "operator-set",
        "--remove",
        "2",
        "--add",
        &compressed,
        "--add",
        &x_only,
    ])
    .unwrap();

    let update = OperatorSetUpdate::new(vec![key.into(), key.into()], vec![2]);
    assert_eq!(
        action,
        MultisigAction::Update(UpdateAction::OperatorSet(update))
    );
}

#[test]
fn operator_set_takes_an_odd_key_as_its_even_twin() {
    let (key, ..) = operator_key();
    let odd = key.negate(SECP256K1).to_string();

    let action = parse_action(&["operator-set", "--add", &odd]).unwrap();

    let update = OperatorSetUpdate::new(vec![key.into()], vec![]);
    assert_eq!(
        action,
        MultisigAction::Update(UpdateAction::OperatorSet(update))
    );
}

#[test]
fn operator_set_needs_a_change() {
    let err = parse_action(&["operator-set"]).unwrap_err();

    assert_eq!(err.kind(), ErrorKind::MissingRequiredArgument);
}

#[test]
fn multisig_updates_use_the_correct_wire_action_and_role() {
    use Role::{AlpenAdministrator, StrataAdministrator, StrataSequencerManager};
    use UpdateTxType::{
        AlpenAdminMultisigUpdate, StrataAdminMultisigUpdate, StrataSecurityCouncilMultisigUpdate,
        StrataSeqManagerMultisigUpdate,
    };

    let [k0, k1, _] = keys();
    let add = address(&k0, Network::Signet);
    let remove = address(&k1, Network::Signet);
    for (command, tx_type, role) in [
        (
            "strata-admin-multisig",
            StrataAdminMultisigUpdate,
            StrataAdministrator,
        ),
        (
            "alpen-admin-multisig",
            AlpenAdminMultisigUpdate,
            AlpenAdministrator,
        ),
        (
            "strata-seq-manager-multisig",
            StrataSeqManagerMultisigUpdate,
            StrataSequencerManager,
        ),
        (
            "strata-security-council-multisig",
            StrataSecurityCouncilMultisigUpdate,
            StrataAdministrator,
        ),
    ] {
        let action = parse_action(&[
            command,
            "--new-threshold",
            "2",
            "--add",
            &add,
            "--remove",
            &remove,
        ])
        .unwrap();
        assert_eq!(action.required_role(), role);
        let MultisigAction::Update(update) = action else {
            panic!("parsed a multisig update");
        };
        assert_eq!(update.update_tx_type(), tx_type);
        let config = match &update {
            UpdateAction::StrataAdminMultisig(u) => u.config(),
            UpdateAction::AlpenAdminMultisig(u) => u.config(),
            UpdateAction::StrataSeqManagerMultisig(u) => u.config(),
            UpdateAction::StrataSecurityCouncilMultisig(u) => u.config(),
            _ => panic!("not a multisig update"),
        };
        assert_eq!(config.new_threshold().get(), 2);
        assert_eq!(
            config.add_members()[0]
                .to_address(Network::Signet)
                .to_string(),
            add
        );
        assert_eq!(
            config.remove_members()[0]
                .to_address(Network::Signet)
                .to_string(),
            remove
        );
    }
}

#[test]
fn conflicting_membership_update_cannot_be_signed_but_can_be_cancelled() {
    let member = address(&keys()[0], Network::Signet);
    let upper = member.to_ascii_uppercase();
    for (first, second, expected) in [
        ("--add", "--add", "duplicate --add member"),
        ("--remove", "--remove", "duplicate --remove member"),
        ("--add", "--remove", "appears in both --add and --remove"),
    ] {
        let args = [
            "alpen-admin-multisig",
            "--new-threshold",
            "2",
            first,
            &member,
            second,
            &upper,
        ];
        let cli = Cli::try_parse_from(
            [
                "asm-admin",
                "message",
                "--network",
                "signet",
                "--seq-no",
                "1",
            ]
            .into_iter()
            .chain(args),
        )
        .unwrap();
        let Command::Message(message) = cli.command else {
            panic!("parsed a message command");
        };
        let error = message.action.into_action(Network::Signet).unwrap_err();
        assert!(error.to_string().contains(expected), "{error:#}");

        let cancel: Vec<_> = ["cancel", "--id", "5"].into_iter().chain(args).collect();
        assert!(matches!(
            parse_action(&cancel).unwrap(),
            MultisigAction::Cancel(_)
        ));
    }
}

#[test]
fn alpen_membership_builds_a_reveal_with_current_quorum() {
    let [k0, k1, k2] = keys();
    let newcomer = SecretKey::from_slice(&[4; 32]).unwrap();
    let newcomer_address = address(&newcomer, Network::Signet);
    let action = MultisigAction::Update(
        AlpenAdminMultisigUpdate::new(
            ThresholdConfigUpdate::try_new(
                vec![P2wpkhAddress::from_pubkey(&PublicKey::from_secret_key(
                    SECP256K1, &newcomer,
                ))],
                vec![],
                NonZero::<u8>::MIN,
            )
            .unwrap(),
        )
        .into(),
    );
    // The resulting threshold is one, but the current authority is still two.
    let one = signatures(&action, 4, Network::Signet, &[(0, &k0)]);
    let two = signatures(&action, 4, Network::Signet, &[(0, &k0), (1, &k1)]);
    let mut params: Value = serde_json::from_str(TESTNET_PARAMS).unwrap();
    let admin = params["genesis"]["subprotocols"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find_map(|s| s.get_mut("Admin"))
        .unwrap();
    let signers = [&k0, &k1, &k2].map(|key| address(key, Network::Signet));
    admin["alpen_administrator"] = json!({ "signers": signers, "threshold": 2 });
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("params.json");
    fs::write(&path, params.to_string()).unwrap();

    let parse = |signatures: Vec<String>| {
        let mut args = vec![
            "asm-admin".to_owned(),
            "verify".to_owned(),
            "--params".to_owned(),
            path.display().to_string(),
            "--seq-no".to_owned(),
            "4".to_owned(),
        ];
        for signature in signatures {
            args.extend(["--signature".to_owned(), signature]);
        }
        args.extend(
            [
                "alpen-admin-multisig",
                "--add",
                &newcomer_address,
                "--new-threshold",
                "1",
            ]
            .map(str::to_owned),
        );
        let Command::Verify(args) = Cli::try_parse_from(args).unwrap().command else {
            panic!("parsed a verify command");
        };
        signed_payload(args.signed, args.action)
    };

    assert!(parse(one).unwrap_err().to_string().contains("insufficient"));
    let (payload, chain) = parse(two).unwrap();
    assert_eq!(payload.action, action);
    let envelope = Envelope::new(payload, chain.magic, chain.network).unwrap();
    let change = envelope.address().script_pubkey();
    let fee_rate = FeeRate::from_sat_per_vb(2).unwrap();
    let value = envelope.commit_value(fee_rate, &change).unwrap();
    let commit = commit_paying(envelope.address(), value);
    envelope.build_reveal(&commit, change, fee_rate).unwrap();
}

#[test]
fn multisig_member_requires_p2wpkh_for_the_requested_network() {
    let wrong_network = address(&keys()[0], Network::Bitcoin);
    let (taproot_key, _) = keys()[0].x_only_public_key(SECP256K1);
    let wrong_type = Address::p2tr(SECP256K1, taproot_key, None, Network::Signet).to_string();
    for (flag, member, expected) in [
        ("--add", wrong_network, "not a signet address"),
        ("--remove", wrong_type, "must be P2WPKH"),
    ] {
        let cli = Cli::try_parse_from([
            "asm-admin",
            "message",
            "--network",
            "signet",
            "--seq-no",
            "1",
            "alpen-admin-multisig",
            "--new-threshold",
            "2",
            flag,
            &member,
        ])
        .unwrap();
        let Command::Message(args) = cli.command else {
            panic!("parsed a message command");
        };
        let error = args.action.into_action(Network::Signet).unwrap_err();
        assert!(format!("{error:#}").contains(expected), "{error:#}");
    }
    assert!(parse_action(&["alpen-admin-multisig", "--new-threshold", "0"]).is_err());
    assert!(parse_action(&["alpen-admin-multisig"]).is_err());
}

#[test]
fn remaining_updates_and_queued_cancel_use_protocol_actions() {
    let (_, compressed, x_only) = operator_key();
    let sequencer = parse_action(&["sequencer", "--pubkey", &x_only]).unwrap();
    assert_eq!(sequencer.required_role(), Role::StrataSequencerManager);
    assert!(parse_action(&["sequencer", "--pubkey", &compressed]).is_err());
    for (command, expected) in [
        ("defcon1", UpdateTxType::Defcon1),
        ("defcon3", UpdateTxType::Defcon3),
    ] {
        let action = parse_action(&[command]).unwrap();
        assert_eq!(action.required_role(), Role::StrataSecurityCouncil);
        let MultisigAction::Update(update) = action else {
            panic!("parsed a Defcon update");
        };
        assert_eq!(update.update_tx_type(), expected);
    }

    let MultisigAction::Update(update) = parse_action(&["defcon3"]).unwrap() else {
        panic!("parsed a Defcon 3 update");
    };
    assert_eq!(
        parse_action(&["cancel", "--id", "5", "defcon3"]).unwrap(),
        MultisigAction::Cancel(CancelAction::new(5, update))
    );
    let cli = Cli::try_parse_from([
        "asm-admin",
        "message",
        "--network",
        "signet",
        "--seq-no",
        "6",
        "cancel",
        "--id",
        "5",
        "defcon1",
    ])
    .unwrap();
    let Command::Message(args) = cli.command else {
        panic!("parsed a message command");
    };
    assert!(
        args.action
            .into_action(Network::Signet)
            .unwrap_err()
            .to_string()
            .contains("cannot be cancelled")
    );
}

#[test]
fn two_of_three_signatures_verify() {
    let [k0, _, k2] = keys();
    let sigs = signatures(
        &asm_stf_vk_action(),
        4,
        Network::Signet,
        &[(0, &k0), (2, &k2)],
    );

    run_verify(explicit_authority(Network::Signet), sigs).unwrap();
}

#[test]
fn one_of_three_is_below_threshold() {
    let [k0, ..] = keys();
    let sigs = signatures(&asm_stf_vk_action(), 4, Network::Signet, &[(0, &k0)]);

    let err = run_verify(explicit_authority(Network::Signet), sigs).unwrap_err();

    assert!(err.to_string().contains("insufficient"), "{err:#}");
}

#[test]
fn signature_under_the_wrong_index_names_the_signer() {
    let [k0, _, k2] = keys();
    let sigs = signatures(
        &asm_stf_vk_action(),
        4,
        Network::Signet,
        &[(1, &k0), (2, &k2)],
    );

    let err = run_verify(explicit_authority(Network::Signet), sigs).unwrap_err();

    assert!(err.to_string().starts_with("signature 1 "), "{err:#}");
}

#[test]
fn signatures_for_another_network_fail() {
    let [k0, _, k2] = keys();
    let sigs = signatures(
        &asm_stf_vk_action(),
        4,
        Network::Regtest,
        &[(0, &k0), (2, &k2)],
    );

    assert!(run_verify(explicit_authority(Network::Signet), sigs).is_err());
}

#[test]
fn signatures_for_another_seq_no_fail() {
    let [k0, _, k2] = keys();
    let sigs = signatures(
        &asm_stf_vk_action(),
        5,
        Network::Signet,
        &[(0, &k0), (2, &k2)],
    );

    assert!(run_verify(explicit_authority(Network::Signet), sigs).is_err());
}

#[test]
fn repeated_signer_index_is_rejected() {
    let [k0, ..] = keys();
    let sig = signatures(&asm_stf_vk_action(), 4, Network::Signet, &[(0, &k0)]);

    assert!(
        run_verify(
            explicit_authority(Network::Signet),
            [sig.clone(), sig].concat()
        )
        .is_err()
    );
}

/// Hardware wallets sign P2WPKH keys with BIP-137 headers 39-42 rather than 31-34.
#[test]
fn p2wpkh_signature_headers_verify() {
    let [k0, k1, _] = keys();
    let message = SigningMessage::for_action(&asm_stf_vk_action(), 4, Network::Signet);
    let sigs = [(0, &k0), (1, &k1)].map(|(index, key)| {
        let mut signature = message.sign(key);
        signature[0] += 8;
        format!("{index}:{}", encode_signature(&signature))
    });

    run_verify(explicit_authority(Network::Signet), sigs.to_vec()).unwrap();
}

#[test]
fn params_file_supplies_the_chain_and_signers() {
    let [k0, k1, k2] = keys();
    let mut params: Value = serde_json::from_str(TESTNET_PARAMS).unwrap();
    let admin = params["genesis"]["subprotocols"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find_map(|s| s.get_mut("Admin"))
        .unwrap();
    let signers = [&k0, &k1, &k2].map(|k| address(k, Network::Signet));
    admin["strata_administrator"] = json!({ "signers": signers, "threshold": 2 });
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("params.json");
    fs::write(&path, params.to_string()).unwrap();
    let authority = vec!["--params".to_owned(), path.display().to_string()];

    let sigs = signatures(
        &asm_stf_vk_action(),
        4,
        Network::Signet,
        &[(0, &k0), (1, &k1)],
    );
    run_verify(authority, sigs).unwrap();
}

#[test]
fn params_file_with_an_admin_state_asks_for_explicit_signers() {
    let [k0, _, _] = keys();
    let mut params: Value = serde_json::from_str(TESTNET_PARAMS).unwrap();
    let admin = params["genesis"]["subprotocols"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find_map(|s| s.get_mut("Admin"))
        .unwrap();
    *admin = json!("00");
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("params.json");
    fs::write(&path, params.to_string()).unwrap();
    let authority = vec!["--params".to_owned(), path.display().to_string()];

    let sigs = signatures(&asm_stf_vk_action(), 4, Network::Signet, &[(0, &k0)]);
    let error = run_verify(authority, sigs).unwrap_err();

    assert!(
        format!("{error:#}").contains("instead of --params"),
        "unexpected error: {error:#}"
    );
}

#[test]
fn params_file_excludes_explicit_signers() {
    let mut args = vec!["asm-admin", "verify", "--params", "params.json"];
    args.extend([
        "--network",
        "signet",
        "--seq-no",
        "1",
        "--signature",
        "0:AAAA",
    ]);
    args.extend(["asm-stf-vk", "--predicate", "AlwaysAccept"]);

    assert!(Cli::try_parse_from(args).is_err());
}

#[test]
fn zero_fee_rate_is_rejected() {
    let signature = format!("0:{}", encode_signature(&[0; 65]));
    let mut args = vec![
        "asm-admin",
        "submit",
        "--params",
        "params.json",
        "--seq-no",
        "1",
    ];
    args.extend([
        "--signature",
        &signature,
        "--btc-url",
        "http://127.0.0.1:8332",
    ]);
    args.extend([
        "--btc-user",
        "user",
        "--btc-password",
        "password",
        "--fee-rate",
        "0",
    ]);
    args.extend(["asm-stf-vk", "--predicate", "AlwaysAccept"]);

    let err = Cli::try_parse_from(args).unwrap_err();

    assert_eq!(err.kind(), ErrorKind::ValueValidation);
}

fn signed_payload_for_tests(network: Network) -> SignedPayload {
    let [k0, _, k2] = keys();
    let action = asm_stf_vk_action();
    let message = SigningMessage::for_action(&action, 4, network);
    let signatures = [(0, &k0), (2, &k2)]
        .map(|(index, key)| IndexedSignature::new(index, message.sign(key)))
        .to_vec();
    SignedPayload::new(4, action, SignatureSet::new(signatures).unwrap())
}

fn commit_paying(address: &Address, value: Amount) -> Transaction {
    Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::null(),
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value,
            script_pubkey: address.script_pubkey(),
        }],
    }
}

#[test]
fn reveal_pays_the_fee_rate_and_returns_the_rest() {
    let envelope = Envelope::new(
        signed_payload_for_tests(Network::Signet),
        MAGIC,
        Network::Signet,
    )
    .unwrap();
    let (key, _) = keys()[0].x_only_public_key(SECP256K1);
    let change = Address::p2tr(SECP256K1, key, None, Network::Signet).script_pubkey();
    let fee_rate = FeeRate::from_sat_per_vb(3).unwrap();
    let value = envelope.commit_value(fee_rate, &change).unwrap();
    let commit = commit_paying(envelope.address(), value + Amount::from_sat(1_000));

    let reveal = envelope
        .build_reveal(&commit, change.clone(), fee_rate)
        .unwrap();

    let fee = value + Amount::from_sat(1_000) - reveal.output[1].value;
    assert_eq!(fee, fee_rate.fee_vb(reveal.vsize() as u64).unwrap());
    assert_eq!(reveal.output[1].script_pubkey, change);
}

#[test]
fn commit_below_the_reveal_cost_is_rejected() {
    let envelope = Envelope::new(
        signed_payload_for_tests(Network::Signet),
        MAGIC,
        Network::Signet,
    )
    .unwrap();
    let change = envelope.address().script_pubkey();
    let fee_rate = FeeRate::from_sat_per_vb(3).unwrap();
    let value = envelope.commit_value(fee_rate, &change).unwrap();
    let commit = commit_paying(envelope.address(), value - Amount::from_sat(1));

    assert!(envelope.build_reveal(&commit, change, fee_rate).is_err());
}

/// The transactions a regtest node accepts and mines carry the payload the ASM decodes.
#[tokio::test]
async fn regtest_node_mines_the_admin_transactions() {
    let (bitcoind, client) = get_bitcoind_and_client();
    mine_blocks(&bitcoind, &client, 101, None).await.unwrap();
    let envelope = Envelope::new(
        signed_payload_for_tests(Network::Regtest),
        MAGIC,
        Network::Regtest,
    )
    .unwrap();
    let fee_rate = FeeRate::from_sat_per_vb(2).unwrap();

    let (commit, reveal) = wallet::build_transactions(&client, &envelope, fee_rate)
        .await
        .unwrap();
    wallet::check_package(&client, &commit, &reveal)
        .await
        .unwrap();
    wallet::broadcast(&client, &commit, &reveal).await.unwrap();
    let [block_hash] = mine_blocks(&bitcoind, &client, 1, None)
        .await
        .unwrap()
        .try_into()
        .unwrap();

    let block = client.get_block(&block_hash).await.unwrap();
    let txids: Vec<_> = block.txdata.iter().map(Transaction::compute_txid).collect();
    assert!(txids.contains(&commit.compute_txid()));
    assert!(txids.contains(&reveal.compute_txid()));
}
