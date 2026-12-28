import os

import flexitest

from factory.asm_rpc.config_cfg import (
    ArtifactSource,
    AsmArtifact,
    BatchConfig,
    ExecutionTargetConfig,
    NativeArtifact,
    OrchestratorConfig,
    Sp1Artifact,
)

from .prover_env import (
    NATIVE_TEST_ASM_PREDICATE,
    NATIVE_TEST_ASM_SIGNING_KEY,
    SP1_GENERATED_DIR,
    ProverEnv,
)

# The first spec whose guest proves several blocks in one ASM proof.
ASM_BATCH_SPEC_ID = 3
# Kept small so a test fills a few batches with few blocks.
BATCH_MAX_BLOCKS = 4


class BatchEnv(ProverEnv):
    """Prover environment that starts under spec 3 and proves up to `BATCH_MAX_BLOCKS` blocks in
    one ASM proof."""

    def _orchestrator_config(
        self, ectx: flexitest.EnvContext, service_name: str = "asm_rpc"
    ) -> OrchestratorConfig:
        config = super()._orchestrator_config(ectx, service_name)
        config.batch = BatchConfig(max_blocks=BATCH_MAX_BLOCKS)
        return config

    def _asm_artifacts(self) -> list[AsmArtifact]:
        source, predicate = _asm_batch_artifact()
        return [AsmArtifact(predicate=predicate, source=source)]

    def _execution_targets(self) -> list[ExecutionTargetConfig]:
        _, predicate = _asm_batch_artifact()
        return [ExecutionTargetConfig(predicate=predicate, spec_id=ASM_BATCH_SPEC_ID)]


def _asm_batch_artifact() -> tuple[ArtifactSource, str]:
    """Pick the spec 3 ASM source matching the binary built by run_test.sh, together with the
    predicate it must resolve to."""
    backend = os.environ.get("ASM_PROVER_BACKEND", "native")
    if backend == "sp1":
        # run_test.sh builds the local guest, which compiles spec 3.
        predicate = (SP1_GENERATED_DIR / "asm-predicate.txt").read_text().strip()
        return Sp1Artifact(elf_path=str(SP1_GENERATED_DIR / "asm.elf")), predicate
    if backend == "native":
        return NativeArtifact(signing_key=NATIVE_TEST_ASM_SIGNING_KEY), NATIVE_TEST_ASM_PREDICATE
    raise ValueError(f"Unknown ASM_PROVER_BACKEND: {backend!r} (expected: native|sp1)")
