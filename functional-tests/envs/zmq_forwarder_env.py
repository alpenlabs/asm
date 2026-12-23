import flexitest

from factory.common_cfg import Duration
from utils.forwarder import TcpForwarder

from .basic_env import BasicEnv

FORWARDER_SERVICE_NAME = "zmq_forwarder"

# Short enough for a test to see the runner replace a dropped connection within seconds.
ZMQ_HEARTBEAT_INTERVAL = Duration(secs=1, nanos=0)


class ZmqForwarderEnv(BasicEnv):
    """bitcoind + strata-asm-runner, with the runner's `hashblock` subscription going
    through a TCP forwarder that a test can make stop delivering."""

    def init(self, ectx: flexitest.EnvContext) -> flexitest.LiveEnv:
        svcs: dict[str, flexitest.Service] = {}

        bitcoind, params_file_path = self._setup_bitcoind_and_params(ectx)
        svcs["bitcoin"] = bitcoind

        forwarder = TcpForwarder(("127.0.0.1", bitcoind.get_prop("zmq_hashblock")))
        forwarder.start()
        svcs[FORWARDER_SERVICE_NAME] = forwarder

        asm_factory = ectx.get_factory("asm_rpc")
        svcs["asm_rpc"] = asm_factory.create_asm_rpc_service(
            {**bitcoind.props, "zmq_hashblock": forwarder.get_prop("port")},
            params_file_path,
            orchestrator=self._orchestrator_config(ectx),
            execution_targets=self._execution_targets(),
            zmq_heartbeat_interval=ZMQ_HEARTBEAT_INTERVAL,
        )

        return flexitest.LiveEnv(svcs)
