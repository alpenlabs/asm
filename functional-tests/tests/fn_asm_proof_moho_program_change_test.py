import logging
from dataclasses import asdict

import flexitest

from envs import ProverEnv
from envs.prover_env import other_moho_source
from utils.utils import (
    assert_restart_refused,
    wait_until_asm_reaches_height,
    wait_until_asm_ready,
    wait_until_bitcoind_ready,
    wait_until_moho_proof_exists,
)


@flexitest.register
class AsmProofMohoProgramChangeTest(flexitest.Test):
    """Refuse to start once the Moho program changes under stored Moho proofs.

    The Moho guest checks the previous proof under the predicate it proves with, so a new program
    cannot extend the old one's proofs. The runner checks this at startup, rather than retry the
    same proof forever.

    Runs in its own env, because it ends with the runner stopped and its config changed.
    """

    def __init__(self, ctx: flexitest.InitContext):
        ctx.set_env(ProverEnv())

    def main(self, ctx: flexitest.RunContext):
        bitcoind_service = ctx.get_service("bitcoin")
        asm_service = ctx.get_service("asm_rpc")

        bitcoin_rpc = bitcoind_service.create_rpc()
        asm_rpc = asm_service.create_rpc()

        wait_until_bitcoind_ready(bitcoin_rpc, timeout=30)
        wait_until_asm_ready(asm_rpc)

        wallet_addr = bitcoin_rpc.proxy.getnewaddress()
        bitcoin_rpc.proxy.generatetoaddress(1, wallet_addr)
        tip_height = bitcoin_rpc.proxy.getblockcount()
        wait_until_asm_reaches_height(asm_rpc, min_height=tip_height)

        tip_hash = bitcoin_rpc.proxy.getblockhash(tip_height)
        logging.info("Waiting for the Moho proof at the tip, height %s", tip_height)
        wait_until_moho_proof_exists(asm_rpc, tip_hash)

        logging.info("Restarting the runner with another Moho program")

        def change_moho_program(config: dict):
            config["orchestrator"]["moho"] = asdict(other_moho_source())

        assert_restart_refused(
            asm_service, change_moho_program, "stored Moho proofs were made under"
        )

        return True
