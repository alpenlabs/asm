from factory.asm_rpc.config_cfg import AsmArtifact, ExecutionTargetConfig

from .batch_env import ASM_V3_SPEC_ID, asm_v3_artifact
from .prover_env import ProverEnv
from .upgrade_v2_env import ASM_V2_SPEC_ID, asm_v2_artifact


class UpgradeV3Env(ProverEnv):
    """Prover environment that starts under spec 2 and can prove spec 3 once an admin
    update activates it."""

    def _asm_artifacts(self) -> list[AsmArtifact]:
        return [
            AsmArtifact(predicate=predicate, source=source)
            for source, predicate in (asm_v2_artifact(), asm_v3_artifact())
        ]

    def _execution_targets(self) -> list[ExecutionTargetConfig]:
        # The first target is the genesis program, so the chain starts under spec 2.
        _, v2_predicate = asm_v2_artifact()
        return [
            ExecutionTargetConfig(predicate=v2_predicate, spec_id=ASM_V2_SPEC_ID),
            ExecutionTargetConfig(predicate=asm_v3_predicate(), spec_id=ASM_V3_SPEC_ID),
        ]


def asm_v3_predicate() -> str:
    """Return the predicate the spec 3 ASM host must resolve to."""
    _, predicate = asm_v3_artifact()
    return predicate
