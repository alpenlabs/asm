import flexitest

from factory.common.asm_params import Block

from .prover_env import ProverEnv


class ShiftedGenesisEnv(ProverEnv):
    """Prover environment whose proof chain starts a few blocks above the ASM genesis.

    Before the runner starts, it mines `offset` blocks on top of the pre-mined chain and makes the
    last of them the proving genesis. The runner folds them all but proves none of them. Its
    `proving_genesis_height` prop gives the height of the proving genesis.
    """

    def __init__(self, offset: int):
        super().__init__()
        self._offset = offset

    def init(self, ectx: flexitest.EnvContext) -> flexitest.LiveEnv:
        bitcoind, params_file_path = self._setup_bitcoind_and_params(ectx)
        bitcoin_rpc = bitcoind.create_rpc()
        wallet_addr = bitcoin_rpc.proxy.getnewaddress()
        bitcoin_rpc.proxy.generatetoaddress(self._offset, wallet_addr)
        height = bitcoin_rpc.proxy.getblockcount()

        orchestrator = self._orchestrator_config(ectx)
        orchestrator.proving_genesis = Block(
            height=height, blkid=bitcoin_rpc.proxy.getblockhash(height)
        )

        asm_rpc = ectx.get_factory("asm_rpc").create_asm_rpc_service(
            bitcoind.props,
            params_file_path,
            orchestrator=orchestrator,
            execution_targets=self._execution_targets(),
        )
        asm_rpc.props["proving_genesis_height"] = height

        return flexitest.LiveEnv({"bitcoin": bitcoind, "asm_rpc": asm_rpc})
