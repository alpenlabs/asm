import os

from factory.asm_rpc.config_cfg import (
    ArtifactSource,
    AsmArtifact,
    ExecutionTargetConfig,
    NativeArtifact,
    Sp1Artifact,
)

from .prover_env import ASM_V2_RELEASE, ProverEnv, fetch_network_release_guest
from .upgrade_env import NATIVE_TEST_ASM_V1_PREDICATE, NATIVE_TEST_ASM_V1_SIGNING_KEY
from .upgrade_v2_env import (
    ASM_V2_SPEC_ID,
    NATIVE_TEST_ASM_V2_PREDICATE,
    NATIVE_TEST_ASM_V2_SIGNING_KEY,
)


class SameSpecEnv(ProverEnv):
    """Prover environment that starts under spec 2 and can prove a second spec 2 program once an
    admin update activates it."""

    def _asm_artifacts(self) -> list[AsmArtifact]:
        return [
            AsmArtifact(predicate=predicate, source=source)
            for source, predicate in _spec_2_programs()
        ]

    def _execution_targets(self) -> list[ExecutionTargetConfig]:
        # The first target is the genesis program.
        return [
            ExecutionTargetConfig(predicate=predicate, spec_id=ASM_V2_SPEC_ID)
            for _, predicate in _spec_2_programs()
        ]


def rotation_predicate() -> str:
    """Return the predicate of the program the test rotates to."""
    _, (_, predicate) = _spec_2_programs()
    return predicate


def _spec_2_programs() -> list[tuple[ArtifactSource, str]]:
    """Return two programs that run spec 2 under different predicates, matching the binary built
    by run_test.sh."""
    backend = os.environ.get("ASM_PROVER_BACKEND", "native")
    if backend == "sp1":
        # The two guests differ only in the confirmation depths they bake in. Spec 2 installs
        # those when it takes over from an older spec, so on a chain that starts under spec 2 both
        # guests run the same rules, whatever params file the runner uses.
        guests = [
            fetch_network_release_guest(ASM_V2_RELEASE, network)
            for network in ("staging", "testnet")
        ]
        return [(Sp1Artifact(elf_path=str(elf)), predicate) for elf, predicate in guests]
    if backend == "native":
        # A native host's predicate comes only from its key, so any second key gives a second
        # program.
        return [
            (
                NativeArtifact(signing_key=NATIVE_TEST_ASM_V2_SIGNING_KEY),
                NATIVE_TEST_ASM_V2_PREDICATE,
            ),
            (
                NativeArtifact(signing_key=NATIVE_TEST_ASM_V1_SIGNING_KEY),
                NATIVE_TEST_ASM_V1_PREDICATE,
            ),
        ]
    raise ValueError(f"Unknown ASM_PROVER_BACKEND: {backend!r} (expected: native|sp1)")
