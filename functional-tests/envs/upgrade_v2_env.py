import os
from pathlib import Path

import flexitest

from factory.asm_rpc.config_cfg import (
    ArtifactSource,
    AsmArtifact,
    ExecutionTargetConfig,
    NativeArtifact,
    OrchestratorConfig,
    Sp1Artifact,
)

from .prover_env import ASM_V2_RELEASE, ProverEnv, fetch_network_release_guest
from .upgrade_env import (
    ASM_V1_SPEC_ID,
    UPGRADE_ADMIN_CONFIRMATION_DEPTH,
    asm_v1_artifact,
    asm_v1_predicate,
)

# Signing key of the native spec 2 host. Distinct from the spec 1 key so the
# two programs have different predicates, as an upgrade requires.
NATIVE_TEST_ASM_V2_SIGNING_KEY = "05" * 32
# Predicate the native ASM host derives from `NATIVE_TEST_ASM_V2_SIGNING_KEY`.
NATIVE_TEST_ASM_V2_PREDICATE = (
    "Bip340Schnorr:62c0a046dacce86ddd0343c6d3c7c79c2208ba0d9c9cf24a6d046d21d21f90f7"
)
ASM_V2_SPEC_ID = 2


class UpgradeV2Env(ProverEnv):
    """Prover environment that starts under spec 1 and can prove spec 2 once an admin
    update activates it."""

    def _orchestrator_config(
        self, ectx: flexitest.EnvContext, service_name: str = "asm_rpc"
    ) -> OrchestratorConfig:
        config = super()._orchestrator_config(ectx, service_name)
        v1_source, v1_predicate = asm_v1_artifact()
        v2_source, v2_predicate = _asm_v2_artifact()
        config.asm_artifacts = [
            AsmArtifact(predicate=v1_predicate, source=v1_source),
            AsmArtifact(predicate=v2_predicate, source=v2_source),
        ]
        return config

    def _execution_targets(self) -> list[ExecutionTargetConfig]:
        # The first target is the genesis program, so the chain starts under spec 1.
        return [
            ExecutionTargetConfig(predicate=asm_v1_predicate(), spec_id=ASM_V1_SPEC_ID),
            ExecutionTargetConfig(predicate=asm_v2_predicate(), spec_id=ASM_V2_SPEC_ID),
        ]

    def _admin_confirmation_depth(self) -> int:
        return UPGRADE_ADMIN_CONFIRMATION_DEPTH


def asm_v2_predicate() -> str:
    """Return the predicate the spec 2 ASM host must resolve to."""
    _, predicate = _asm_v2_artifact()
    return predicate


def _asm_v2_artifact() -> tuple[ArtifactSource, str]:
    """Pick the spec 2 ASM source matching the binary built by run_test.sh, together with the
    predicate it must resolve to."""
    backend = os.environ.get("ASM_PROVER_BACKEND", "native")
    if backend == "sp1":
        # The local guest build compiles a newer spec, so spec 2 comes from its release. That
        # release has a guest per network, and each bakes in its network's spec_v2 section. The
        # runner executes with the section of the file at ASM_PARAMS_PATH, so take the guest of
        # the network that file is for.
        elf, predicate = fetch_network_release_guest(ASM_V2_RELEASE, _params_network())
        return Sp1Artifact(elf_path=str(elf)), predicate
    if backend == "native":
        return (
            NativeArtifact(signing_key=NATIVE_TEST_ASM_V2_SIGNING_KEY),
            NATIVE_TEST_ASM_V2_PREDICATE,
        )
    raise ValueError(f"Unknown ASM_PROVER_BACKEND: {backend!r} (expected: native|sp1)")


# Networks with a released spec 2 guest. `dev` gets none.
RELEASED_NETWORKS = ("staging", "testnet", "mainnet")


def _params_network() -> str:
    """Return the network of the params file at `ASM_PARAMS_PATH`, named like `staging.json`."""
    path = os.environ.get("ASM_PARAMS_PATH")
    if path is None:
        raise RuntimeError("ASM_PARAMS_PATH is unset; source env.bash first")
    network = Path(path).stem
    if network not in RELEASED_NETWORKS:
        raise RuntimeError(
            f"spec 2 has no released guest for {network!r}. On the sp1 backend, set "
            "ASM_PARAMS_PATH to crates/params/envs/staging.json."
        )
    return network
