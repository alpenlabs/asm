import functools
import hashlib
import logging
import os
from pathlib import Path

import flexitest
import requests

from factory.asm_rpc.config_cfg import (
    ArtifactSource,
    AsmArtifact,
    Duration,
    NativeArtifact,
    OrchestratorConfig,
    Sp1Artifact,
)

from .basic_env import BasicEnv

# Hardcoded deterministic 32-byte test keys for the native backend.
# Each host gets its own key so the native predicate key is stable across
# runs. Distinct, non-zero values (the zero scalar is rejected by
# `k256::schnorr::SigningKey::from_bytes`).
NATIVE_TEST_ASM_SIGNING_KEY = "01" * 32
NATIVE_TEST_MOHO_SIGNING_KEY = "02" * 32
# Signing key of a native Moho host other than the env's, so its predicate differs.
NATIVE_TEST_OTHER_MOHO_SIGNING_KEY = "06" * 32
# Predicate the native ASM host derives from `NATIVE_TEST_ASM_SIGNING_KEY`.
NATIVE_TEST_ASM_PREDICATE = (
    "Bip340Schnorr:1b84c5567b126440995d3ed5aaba0565d71e1834604819ff9c17f5e9d5dd078f"
)

REPO_ROOT = Path(__file__).resolve().parents[2]
SP1_GENERATED_DIR = REPO_ROOT / "guest-builder" / "sp1" / "generated"

ASM_RELEASES_URL = "https://github.com/alpenlabs/asm/releases/download"

# The last ASM release whose guest compiles spec 0.
ASM_V0_RELEASE = "v0.4.0"
# The last ASM release whose guest compiles spec 1.
ASM_V1_RELEASE = "v0.5.0-rc.2"
# The last ASM release whose guests compile spec 2, one per network.
ASM_V2_RELEASE = "v0.6.2"


class ProverEnv(BasicEnv):
    """Functional-test environment with proof orchestrator enabled."""

    def _orchestrator_config(
        self, ectx: flexitest.EnvContext, service_name: str = "asm_rpc"
    ) -> OrchestratorConfig:
        envdd_path = Path(ectx.envdd_path)
        proof_db_path = str((envdd_path / service_name / "proof_db").resolve())
        return OrchestratorConfig(
            tick_interval=Duration(secs=1, nanos=0),
            max_concurrent_proofs=4,
            proof_db_path=proof_db_path,
            moho=_moho_source(),
            asm_artifacts=self._asm_artifacts(),
        )

    def _asm_artifacts(self) -> list[AsmArtifact]:
        """Return the ASM programs the prover loads."""
        source, predicate = _asm_v0_artifact()
        return [AsmArtifact(predicate=predicate, source=source)]

    def _asm_predicate(self) -> str:
        _, asm_predicate = _asm_v0_artifact()
        return asm_predicate


def _moho_source() -> ArtifactSource:
    """Pick the Moho source matching the binary built by run_test.sh."""
    backend = os.environ.get("ASM_PROVER_BACKEND", "native")
    if backend == "sp1":
        return Sp1Artifact(elf_path=str(SP1_GENERATED_DIR / "moho.elf"))
    if backend == "native":
        return NativeArtifact(signing_key=NATIVE_TEST_MOHO_SIGNING_KEY)
    raise ValueError(f"Unknown ASM_PROVER_BACKEND: {backend!r} (expected: native|sp1)")


def _asm_v0_artifact() -> tuple[ArtifactSource, str]:
    """Pick the spec 0 ASM source matching the binary built by run_test.sh, together with the
    predicate it must resolve to."""
    backend = os.environ.get("ASM_PROVER_BACKEND", "native")
    if backend == "sp1":
        # The local guest build compiles the newest spec, so spec 0 comes from its release.
        elf, predicate = fetch_release_guest(ASM_V0_RELEASE)
        return Sp1Artifact(elf_path=str(elf)), predicate
    if backend == "native":
        return NativeArtifact(signing_key=NATIVE_TEST_ASM_SIGNING_KEY), NATIVE_TEST_ASM_PREDICATE
    raise ValueError(f"Unknown ASM_PROVER_BACKEND: {backend!r} (expected: native|sp1)")


def other_moho_source() -> ArtifactSource:
    """Pick a Moho source with another predicate than the env's, for the binary built by
    run_test.sh."""
    backend = os.environ.get("ASM_PROVER_BACKEND", "native")
    if backend == "sp1":
        # Any SP1 program has another predicate than the Moho guest. The local ASM guest is the
        # one run_test.sh already builds.
        return Sp1Artifact(elf_path=str(SP1_GENERATED_DIR / "asm.elf"))
    if backend == "native":
        return NativeArtifact(signing_key=NATIVE_TEST_OTHER_MOHO_SIGNING_KEY)
    raise ValueError(f"Unknown ASM_PROVER_BACKEND: {backend!r} (expected: native|sp1)")


@functools.cache
def fetch_release_guest(release: str) -> tuple[Path, str]:
    """Download the ASM guest of `release`, once per run.

    Checks the ELF and the predicate against the release's `SHA256SUMS`, writes the ELF next to
    the local build, and returns its path together with the predicate.
    """
    logging.info("Fetching the ASM guest of release %s", release)

    sums = _download_release_file(release, "SHA256SUMS").decode()
    digests = {name: digest for digest, name in (line.split() for line in sums.splitlines())}

    def download_checked(name: str) -> bytes:
        data = _download_release_file(release, name)
        digest = hashlib.sha256(data).hexdigest()
        if digest != digests[name]:
            raise RuntimeError(f"{name} has sha256 {digest}, release lists {digests[name]}")
        return data

    elf = download_checked("asm.elf")
    predicate = download_checked("asm-predicate.txt").decode().strip()
    return _write_release_elf(f"asm-{release}.elf", elf), predicate


@functools.cache
def fetch_network_release_guest(release: str, network: str) -> tuple[Path, str]:
    """Download `network`'s ASM guest of `release`, once per run.

    From v0.6.1 on, a release has one guest per network, built with that network's params file,
    and no `SHA256SUMS`. Releases are immutable and attested, so this trusts the download.
    Returns the ELF's path together with the predicate.
    """
    logging.info("Fetching the %s ASM guest of release %s", network, release)
    elf = _download_release_file(release, f"{network}-asm.elf")
    predicate = _download_release_file(release, f"{network}-asm-predicate.txt").decode().strip()
    return _write_release_elf(f"asm-{release}-{network}.elf", elf), predicate


def _download_release_file(release: str, name: str) -> bytes:
    response = requests.get(f"{ASM_RELEASES_URL}/{release}/{name}", timeout=60)
    response.raise_for_status()
    return response.content


def _write_release_elf(name: str, elf: bytes) -> Path:
    """Write a downloaded ELF next to the local build and return its path."""
    elf_path = SP1_GENERATED_DIR / name
    SP1_GENERATED_DIR.mkdir(parents=True, exist_ok=True)
    elf_path.write_bytes(elf)
    return elf_path
