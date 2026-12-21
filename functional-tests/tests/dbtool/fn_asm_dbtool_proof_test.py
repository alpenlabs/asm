import logging

import flexitest

from envs import ProverEnv
from utils.dbtool import (
    proof_db_path,
    run_dbtool,
    run_dbtool_json,
    snapshot_db,
)
from utils.utils import (
    wait_until_asm_proof_exists,
    wait_until_asm_reaches_height,
    wait_until_asm_ready,
    wait_until_bitcoind_ready,
    wait_until_moho_proof_exists,
)


@flexitest.register
class AsmDbtoolProofTest(flexitest.Test):
    """`proof` domain reads the proofs and bookkeeping the prover persisted.

    Runs under the `prover` env so the orchestrator populates the proof DB with
    ASM and Moho proofs. Native proving still goes through the remote-host
    interface, so it writes mapping rows like any other backend; status rows are
    cleared as each proof completes, so that tree is normally empty by the time
    the runner stops.
    """

    def __init__(self, ctx: flexitest.InitContext):
        # A dedicated prover env, not the shared `prover` one: the test stops the
        # runner to release sled's lock for offline dbtool inspection, which must
        # not disturb other tests. flexitest tears this env down afterwards.
        ctx.set_env(ProverEnv())

    def main(self, ctx: flexitest.RunContext):
        bitcoind_service = ctx.get_service("bitcoin")
        asm_service = ctx.get_service("asm_rpc")

        bitcoin_rpc = bitcoind_service.create_rpc()
        asm_rpc = asm_service.create_rpc()

        wait_until_bitcoind_ready(bitcoin_rpc, timeout=30)
        wait_until_asm_ready(asm_rpc)

        start_height = bitcoin_rpc.proxy.getblockcount()
        wallet_addr = bitcoin_rpc.proxy.getnewaddress()
        num_blocks = 3
        bitcoin_rpc.proxy.generatetoaddress(num_blocks, wallet_addr)

        target_height = start_height + num_blocks
        wait_until_asm_reaches_height(asm_rpc, min_height=target_height)

        # The proof DB is only written once the orchestrator finishes proving,
        # so wait for both proofs to land before stopping the runner.
        target_block_hash = bitcoin_rpc.proxy.getblockhash(target_height)
        wait_until_asm_proof_exists(asm_rpc, target_block_hash)
        wait_until_moho_proof_exists(asm_rpc, target_block_hash)

        db_path = asm_service.props["db_path"]
        proof_db = proof_db_path(db_path)
        # Stopping the runner releases sled's lock so dbtool can open the proof DB.
        asm_service.stop()
        logging.info("runner stopped; proof DB at %s", proof_db)

        # Pointing a proof command at the wrong database must fail up front
        # rather than silently materializing empty proof trees in a directory
        # dbtool doesn't own (and then reading them back as an empty store).
        code, _out, err = run_dbtool(db_path, "proof", "asm", "list")
        assert code != 0 and "proof DB" in err, (code, err)

        # proof asm: list has entries; a listed range round-trips through get.
        asm_list = run_dbtool_json(proof_db, "proof", "asm", "list")
        assert asm_list["count"] > 0, f"expected ASM proofs, got {asm_list}"
        asm_range = asm_list["entries"][0]["range"]
        asm_got = run_dbtool_json(proof_db, "proof", "asm", "get", asm_range)
        assert asm_got["found"] is True and asm_got["proof_hex"], asm_got
        asm_missing = run_dbtool_json(proof_db, "proof", "asm", "get", f"999999:{'00' * 32}")
        assert asm_missing["found"] is False, asm_missing

        # proof moho: list / latest / get round-trip / get (missing).
        moho_list = run_dbtool_json(proof_db, "proof", "moho", "list")
        assert moho_list["count"] > 0, moho_list
        latest = run_dbtool_json(proof_db, "proof", "moho", "latest")
        assert latest["found"] is True and latest["proof_hex"], latest

        # The printed `commitment` field must feed straight back into `get`.
        moho_block = moho_list["entries"][0]
        commitment = moho_block["commitment"]
        assert commitment == f"{moho_block['height']}:{moho_block['blkid']}", moho_block
        moho_got = run_dbtool_json(proof_db, "proof", "moho", "get", commitment)
        assert moho_got["found"] is True and moho_got["proof_hex"], moho_got
        moho_missing = run_dbtool_json(proof_db, "proof", "moho", "get", f"999999:{'00' * 32}")
        assert moho_missing["found"] is False, moho_missing

        # batch: the runner does not seal batches yet, so the table is empty.
        batch_list = run_dbtool_json(proof_db, "proof", "batch", "list")
        assert batch_list == {"count": 0, "entries": []}, batch_list
        batch_missing = run_dbtool_json(proof_db, "proof", "batch", "get", commitment)
        assert batch_missing["found"] is False, batch_missing

        # mapping: one row per submitted proof, and nothing ever removes them,
        # so every proof above is represented here.
        mapping_list = run_dbtool_json(proof_db, "proof", "mapping", "list")
        assert mapping_list["count"] > 0, mapping_list

        # status: rows are dropped once reconcile stores the finished proof, so
        # the tree drains rather than staying empty. Lists work either way.
        status_list = run_dbtool_json(proof_db, "proof", "status", "list")
        assert status_list["count"] >= 0, status_list
        in_progress = run_dbtool_json(proof_db, "proof", "status", "in-progress")
        assert in_progress["count"] >= 0, in_progress
        status_missing = run_dbtool_json(proof_db, "proof", "status", "get", "deadbeef")
        assert status_missing["found"] is False, status_missing

        # write gate: every prune refuses without --write.
        for args in (("prune",), ("asm", "prune"), ("moho", "prune"), ("batch", "prune")):
            code, _out, err = run_dbtool(proof_db, "proof", *args, "--before", "1")
            assert code != 0 and "write" in err.lower(), (args, code, err)

        # write path (on a snapshot so the original is untouched): delete removes
        # the Moho proof and a subsequent get reports it gone.
        snap = snapshot_db(proof_db)
        deleted = run_dbtool_json(snap, "--write", "proof", "moho", "delete", commitment)
        assert deleted["deleted"] is True, deleted
        gone = run_dbtool_json(snap, "proof", "moho", "get", commitment)
        assert gone["found"] is False, gone
        no_batch = run_dbtool_json(snap, "--write", "proof", "batch", "delete", commitment)
        assert no_batch["deleted"] is False, no_batch

        # Per-kind prune (on a fresh snapshot): each one empties its own kind
        # and leaves the other kind alone.
        snap = snapshot_db(proof_db)
        past_moho = max(e["height"] for e in moho_list["entries"]) + 1
        run_dbtool_json(snap, "--write", "proof", "moho", "prune", "--before", str(past_moho))
        assert run_dbtool_json(snap, "proof", "moho", "list")["count"] == 0
        assert run_dbtool_json(snap, "proof", "asm", "list")["count"] == asm_list["count"]

        snap = snapshot_db(proof_db)
        past_asm = max(e["end"]["height"] for e in asm_list["entries"]) + 1
        run_dbtool_json(snap, "--write", "proof", "asm", "prune", "--before", str(past_asm))
        assert run_dbtool_json(snap, "proof", "asm", "list")["count"] == 0
        assert run_dbtool_json(snap, "proof", "moho", "list")["count"] == moho_list["count"]

        return True
