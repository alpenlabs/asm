import logging

import flexitest

from constants import INITIAL_BLOCKS
from envs.basic_env import ASM_GENESIS_OFFSET
from envs.batch_env import BATCH_MAX_BLOCKS
from utils.utils import (
    wait_until,
    wait_until_asm_reaches_height,
    wait_until_asm_ready,
    wait_until_bitcoind_ready,
    wait_until_moho_proof_exists,
)


@flexitest.register
class AsmProofBatchTest(flexitest.Test):
    """The prover proves committed blocks in batches of `BATCH_MAX_BLOCKS`.

    The first batch starts right after genesis, so with no predicate update every batch ends at
    genesis plus a multiple of `BATCH_MAX_BLOCKS`. Only those blocks get a Moho proof. Blocks past
    the last full batch wait in the open batch, which lives only in memory. A restart has to find
    them again from durable state and still prove them once the batch fills.
    """

    def __init__(self, ctx: flexitest.InitContext):
        ctx.set_env("batch")

    def main(self, ctx: flexitest.RunContext):
        bitcoind_service = ctx.get_service("bitcoin")
        asm_service = ctx.get_service("asm_rpc")

        bitcoin_rpc = bitcoind_service.create_rpc()
        asm_rpc = asm_service.create_rpc()

        wait_until_bitcoind_ready(bitcoin_rpc, timeout=30)
        wait_until_asm_ready(asm_rpc)

        genesis_height = INITIAL_BLOCKS - ASM_GENESIS_OFFSET
        wallet_addr = bitcoin_rpc.proxy.getnewaddress()

        def mine_to(height: int):
            count = height - bitcoin_rpc.proxy.getblockcount()
            bitcoin_rpc.proxy.generatetoaddress(count, wallet_addr)
            wait_until_asm_reaches_height(asm_rpc, min_height=height)

        def batch_end(index: int) -> int:
            return genesis_height + index * BATCH_MAX_BLOCKS

        # Two full batches, then two blocks that stay in the open batch.
        tip_height = batch_end(2) + 2
        mine_to(tip_height)

        wait_until_moho_proof_exists(asm_rpc, bitcoin_rpc.proxy.getblockhash(batch_end(2)))
        for height in range(genesis_height + 1, batch_end(2) + 1):
            proof = asm_rpc.strata_asm_getMohoProof(bitcoin_rpc.proxy.getblockhash(height))
            if height in (batch_end(1), batch_end(2)):
                assert proof is not None, f"no Moho proof at batch end {height}"
            else:
                assert proof is None, f"Moho proof at {height}, inside a batch"
        logging.info("blocks up to %s were proven in batches of %s", batch_end(2), BATCH_MAX_BLOCKS)

        open_batch = (batch_end(2) + 1, tip_height)
        wait_until_open_batch(asm_rpc, open_batch)

        logging.info("restarting ASM runner with open batch %s", open_batch)
        asm_service.stop()
        asm_service.start()
        asm_rpc = asm_service.create_rpc()
        wait_until_asm_ready(asm_rpc)

        # No block arrives here, so the open batch can only come back from the planner's walk.
        wait_until_open_batch(asm_rpc, open_batch)

        mine_to(batch_end(3))
        wait_until_moho_proof_exists(asm_rpc, bitcoin_rpc.proxy.getblockhash(batch_end(3)))
        logging.info("the batch left open by the restart was proven up to %s", batch_end(3))

        return True


def wait_until_open_batch(asm_rpc, heights: tuple[int, int]):
    """Wait until the prover reports an open batch from `heights[0]` to `heights[1]`."""

    def check():
        batch = asm_rpc.strata_asm_getProverStatus()["open_batch"]
        return batch is not None and (batch["start"]["height"], batch["end"]["height"]) == heights

    wait_until(check, timeout=60, error_msg=f"open batch never reached {heights}")
