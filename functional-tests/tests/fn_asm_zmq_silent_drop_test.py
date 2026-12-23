import logging

import flexitest

from envs.zmq_forwarder_env import FORWARDER_SERVICE_NAME
from rpc.asm_types import AsmStatus
from utils.utils import (
    wait_until,
    wait_until_asm_reaches_height,
    wait_until_asm_ready,
    wait_until_bitcoind_ready,
)

# How long the runner gets to notice the dropped connection and replace it.
RECOVERY_TIMEOUT = 30


@flexitest.register
class AsmZmqSilentDropTest(flexitest.Test):
    """The runner keeps following the chain after its ZMQ connection is silently dropped.

    A device on the path to bitcoind can forget an idle connection and tell neither end. The
    connection then stays open and delivers nothing, and the watcher subscribes without ever
    sending, so no write of its own can reveal the loss.

    The test puts a forwarder between the runner and bitcoind's `hashblock` publisher and
    makes it stop delivering. The runner must replace the connection on its own. It must then
    also process the block announced into the dropped connection, which ZMQ never replays.
    """

    def __init__(self, ctx: flexitest.InitContext):
        ctx.set_env("zmq_forwarder")

    def main(self, ctx: flexitest.RunContext):
        bitcoind_service = ctx.get_service("bitcoin")
        asm_service = ctx.get_service("asm_rpc")
        forwarder = ctx.get_service(FORWARDER_SERVICE_NAME)

        bitcoin_rpc = bitcoind_service.create_rpc()
        asm_rpc = asm_service.create_rpc()

        wait_until_bitcoind_ready(bitcoin_rpc, timeout=30)
        wait_until_asm_ready(asm_rpc)

        wallet_addr = bitcoin_rpc.proxy.getnewaddress()

        # A block mined now reaches the runner only through the forwarder, so this also
        # proves that the connection about to be dropped is the one carrying blocks.
        bitcoin_rpc.proxy.generatetoaddress(1, wallet_addr)
        relayed_height = bitcoin_rpc.proxy.getblockcount()
        wait_until_asm_reaches_height(asm_rpc, min_height=relayed_height)

        forwarder.drop_connections_silently()

        bitcoin_rpc.proxy.generatetoaddress(1, wallet_addr)
        dropped_height = bitcoin_rpc.proxy.getblockcount()
        dropped_hash = bitcoin_rpc.proxy.getblockhash(dropped_height)
        logging.info("block %s was announced into the dropped connection", dropped_height)

        # ZMQ does not replay, so the runner hears of the dropped block only through a later
        # one. Each poll mines a block for the replaced connection to carry.
        def processed_dropped_block() -> bool:
            bitcoin_rpc.proxy.generatetoaddress(1, wallet_addr)
            status = AsmStatus.from_dict(asm_rpc.strata_asm_getStatus())
            return status.cur_block is not None and status.cur_block.height >= dropped_height

        wait_until(
            processed_dropped_block,
            timeout=RECOVERY_TIMEOUT,
            error_msg="runner stopped processing blocks after its ZMQ connection was dropped",
        )

        assert asm_rpc.strata_asm_getAnchorState(dropped_hash) is not None, (
            f"no anchor state for block {dropped_height}, announced into the dropped connection"
        )

        return True
