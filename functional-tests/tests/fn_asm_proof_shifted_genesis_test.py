import logging
from pathlib import Path

import flexitest
import toml

from envs import ShiftedGenesisEnv
from utils.utils import (
    wait_until,
    wait_until_asm_reaches_height,
    wait_until_asm_ready,
    wait_until_bitcoind_ready,
    wait_until_moho_proof_exists,
)

# Blocks mined before the runner starts. The last of them is the proving genesis.
PROVING_GENESIS_OFFSET = 3
# Blocks mined above the proving genesis once the runner is up.
NUM_BLOCKS = 3


@flexitest.register
class AsmProofShiftedGenesisTest(flexitest.Test):
    """Prove from a proving genesis above the ASM genesis.

    The runner folds every block from the ASM genesis but proves only the blocks above the
    proving genesis. It stores a Moho proof only once the proof verifies against the Moho state
    at the proving genesis, so a stored proof shows the chain starts there.

    Runs in its own env, because it ends with the runner stopped and its config changed.
    """

    def __init__(self, ctx: flexitest.InitContext):
        ctx.set_env(ShiftedGenesisEnv(PROVING_GENESIS_OFFSET))

    def main(self, ctx: flexitest.RunContext):
        bitcoind_service = ctx.get_service("bitcoin")
        asm_service = ctx.get_service("asm_rpc")

        bitcoin_rpc = bitcoind_service.create_rpc()
        asm_rpc = asm_service.create_rpc()

        wait_until_bitcoind_ready(bitcoin_rpc, timeout=30)
        wait_until_asm_ready(asm_rpc)

        genesis_height = asm_service.get_prop("proving_genesis_height")
        wallet_addr = bitcoin_rpc.proxy.getnewaddress()
        bitcoin_rpc.proxy.generatetoaddress(NUM_BLOCKS, wallet_addr)
        tip_height = genesis_height + NUM_BLOCKS
        wait_until_asm_reaches_height(asm_rpc, min_height=tip_height)

        tip_hash = bitcoin_rpc.proxy.getblockhash(tip_height)
        logging.info("Waiting for the Moho proof at the tip, height %s", tip_height)
        wait_until_moho_proof_exists(asm_rpc, tip_hash)

        # The first block above the genesis has no earlier proof to extend.
        first_hash = bitcoin_rpc.proxy.getblockhash(genesis_height + 1)
        assert asm_rpc.strata_asm_getMohoProof(first_hash) is not None, (
            f"no Moho proof at height {genesis_height + 1}, the first above the proving genesis"
        )

        # The prover proves lower blocks first, so by now it would have proven these if it
        # proved them at all.
        for height in range(genesis_height - PROVING_GENESIS_OFFSET, genesis_height + 1):
            block_hash = bitcoin_rpc.proxy.getblockhash(height)
            assert asm_rpc.strata_asm_getMohoState(block_hash) is not None, (
                f"the Moho worker did not fold height {height}"
            )
            assert asm_rpc.strata_asm_getAsmProof(block_hash) is None, (
                f"ASM proof at height {height}, at or below the proving genesis"
            )
            assert asm_rpc.strata_asm_getMohoProof(block_hash) is None, (
                f"Moho proof at height {height}, at or below the proving genesis"
            )

        # The stored proofs start from the proving genesis. Moving it would chain new proofs
        # onto them, so the runner refuses to start.
        logging.info("Restarting the runner with the proving genesis moved up one block")
        asm_service.stop()
        config_path = asm_service.get_prop("config_path")
        config = toml.load(config_path)
        config["orchestrator"]["proving_genesis"] = {
            "height": genesis_height + 1,
            "blkid": first_hash,
        }
        with open(config_path, "w") as f:
            toml.dump(config, f)

        asm_service.start()
        wait_until(
            lambda: not asm_service.check_status(),
            timeout=60,
            error_msg="runner kept running with a moved proving genesis",
        )
        log = Path(asm_service.get_prop("log_path")).read_text()
        assert "stored Moho proofs start from" in log, (
            "runner exited without reporting the genesis mismatch"
        )

        return True
