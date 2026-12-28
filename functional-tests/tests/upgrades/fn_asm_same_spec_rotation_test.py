import logging

import flexitest

from envs.basic_env import ADMIN_SECRET_KEY
from envs.same_spec_env import rotation_predicate
from envs.upgrade_v2_env import ASM_V2_SPEC_ID
from factory.common.asm_params import load_runtime_params
from utils.admin_cli import submit_asm_stf_update
from utils.utils import (
    anchor_spec_id,
    wait_until_asm_reaches_height,
    wait_until_asm_ready,
    wait_until_bitcoind_ready,
    wait_until_moho_proof_exists,
)


@flexitest.register
class AsmSameSpecRotationTest(flexitest.Test):
    """Rotate to a second program of the running spec, as when a rebuilt guest changes the
    predicate but not the rules.

    Every block runs under the same spec, but the blocks after the enacting one need a proof from
    the other program. A Moho proof past the rotation can only exist if the prover picked each
    host by predicate. The runner restarts right after the rotation, when the spec ID no longer
    tells the two programs apart.
    """

    def __init__(self, ctx: flexitest.InitContext):
        ctx.set_env("same_spec")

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
            predicate=rotation_predicate(),
        )
        [submit_hash] = bitcoin_rpc.proxy.generatetoaddress(1, wallet_addr)
        assert txid in bitcoin_rpc.proxy.getblock(submit_hash)["tx"], (
            f"update tx {txid} was not mined in {submit_hash}"
        )

        # A chain that starts under spec 2 queues updates with the runtime depths.
        depth = load_runtime_params()["spec_v2"]["confirmation_depths"]["asm_stf_vk_update"]
        enact_height = initial_height + 1 + depth
        bitcoin_rpc.proxy.generatetoaddress(depth, wallet_addr)
        wait_until_asm_reaches_height(asm_rpc, min_height=enact_height)
        wait_until_moho_proof_exists(asm_rpc, bitcoin_rpc.proxy.getblockhash(enact_height))
        logging.info("first program proved up to enacting block %s", enact_height)

        asm_service.stop()
        asm_service.start()
        asm_rpc = asm_service.create_rpc()
        wait_until_asm_ready(asm_rpc)

        tip_height = enact_height + 2
        bitcoin_rpc.proxy.generatetoaddress(2, wallet_addr)
        wait_until_asm_reaches_height(asm_rpc, min_height=tip_height)
        wait_until_moho_proof_exists(asm_rpc, bitcoin_rpc.proxy.getblockhash(tip_height))
        logging.info("second program proved up to %s", tip_height)

        for height in range(initial_height + 1, tip_height + 1):
            spec_id = anchor_spec_id(asm_rpc, bitcoin_rpc.proxy.getblockhash(height))
            assert spec_id == ASM_V2_SPEC_ID, f"block {height} ran under spec {spec_id}"

        return True
