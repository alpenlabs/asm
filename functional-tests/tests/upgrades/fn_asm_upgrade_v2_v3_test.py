import logging

import flexitest

from envs.basic_env import ADMIN_SECRET_KEY
from envs.batch_env import ASM_V3_SPEC_ID
from envs.upgrade_v2_env import ASM_V2_SPEC_ID
from envs.upgrade_v3_env import asm_v3_predicate
from factory.common.asm_params import DEFAULT_SAFE_HARBOR_DESCRIPTOR, load_runtime_params
from utils.admin_cli import submit_asm_stf_update
from utils.utils import (
    anchor_spec_id,
    safe_harbor_descriptor,
    wait_until_asm_proof_exists,
    wait_until_asm_reaches_height,
    wait_until_asm_ready,
    wait_until_bitcoind_ready,
    wait_until_moho_proof_exists,
)


@flexitest.register
class AsmUpgradeV2V3Test(flexitest.Test):
    """Activate spec 3 on a chain that started under spec 2, and check that execution and
    the recursive proof chain continue across the switch.

    Spec 3 migrates the bridge section in its first block and proves it with a guest that reads
    batches, so a Moho proof past the switch can only exist if the prover handled both. The
    bridge RPC has to keep serving blocks from before and after the migration.
    """

    def __init__(self, ctx: flexitest.InitContext):
        ctx.set_env("upgrade_v3")

    def main(self, ctx: flexitest.RunContext):
        bitcoind_service = ctx.get_service("bitcoin")
        asm_service = ctx.get_service("asm_rpc")

        bitcoin_rpc = bitcoind_service.create_rpc()
        asm_rpc = asm_service.create_rpc()

        wait_until_bitcoind_ready(bitcoin_rpc, timeout=30)
        wait_until_asm_ready(asm_rpc)

        wallet_addr = bitcoin_rpc.proxy.getnewaddress()
        initial_height = bitcoin_rpc.proxy.getblockcount()

        txid = submit_asm_stf_update(
            bitcoind_service,
            admin_secret_key=ADMIN_SECRET_KEY,
            seqno=1,
            predicate=asm_v3_predicate(),
        )
        [submit_hash] = bitcoin_rpc.proxy.generatetoaddress(1, wallet_addr)
        assert txid in bitcoin_rpc.proxy.getblock(submit_hash)["tx"], (
            f"update tx {txid} was not mined in {submit_hash}"
        )

        # A chain that starts under spec 2 queues updates with the runtime depths.
        depth = load_runtime_params()["spec_v2"]["confirmation_depths"]["asm_stf_vk_update"]
        enact_height = initial_height + 1 + depth
        tip_height = enact_height + 2
        bitcoin_rpc.proxy.generatetoaddress(depth + 2, wallet_addr)
        wait_until_asm_reaches_height(asm_rpc, min_height=tip_height)

        for height in range(initial_height + 1, tip_height + 1):
            expected = ASM_V2_SPEC_ID if height <= enact_height else ASM_V3_SPEC_ID
            spec_id = anchor_spec_id(asm_rpc, bitcoin_rpc.proxy.getblockhash(height))
            assert spec_id == expected, (
                f"block {height} ran under spec {spec_id}, expected {expected} "
                f"(update enacted at {enact_height})"
            )
        logging.info("Spec switched from 2 to 3 after enacting block %s", enact_height)

        # The bridge RPC reads the old layout at the enacting block and the new one after it.
        for height in (enact_height, enact_height + 1, tip_height):
            descriptor = safe_harbor_descriptor(asm_rpc, bitcoin_rpc, height)
            assert descriptor == DEFAULT_SAFE_HARBOR_DESCRIPTOR, (
                f"unexpected safe harbor {descriptor} at height {height}"
            )

        first_v3_hash = bitcoin_rpc.proxy.getblockhash(enact_height + 1)
        wait_until_asm_proof_exists(asm_rpc, first_v3_hash)
        wait_until_moho_proof_exists(asm_rpc, bitcoin_rpc.proxy.getblockhash(tip_height))
        logging.info("Moho proof exists under spec 3 at height %s", tip_height)

        return True
