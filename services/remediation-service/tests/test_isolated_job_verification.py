"""The `isolated_job` verification level is removed.

Its only producer was the Cloud Run job driver, which is gone with the Google Cloud deployment.
These tests pin what is left: evidence that still claims the level is refused as invalid rather
than trusted, whatever the policy says, and the policy flag that used to govern the level is
still accepted on the wire because the API control plane still sends it.
"""
from __future__ import annotations

import sys
from typing import Any

import pytest

from src.models import RepairRequest
from src.patches import build_patch_bundle
from src.retrieval import Snapshot
from src.sandbox import InProcessSandboxBroker, LocalSubprocessDriver
from src.verification import Verifier
from src.verification.verifier import SANDBOX_VERIFICATION_LEVELS, VERIFICATION_LEVEL_ORDER, VERIFICATION_LEVELS
from tests.conftest import whole_file_change

IMAGE_DIGEST = "registry.example/remediation@sha256:" + "a" * 64
REPAIRED = "export function loadUser(db, id) {\n  return db.query('SELECT * FROM users WHERE id = $1', [id]);\n}\n"
EXPLOIT = [sys.executable, "-c", "import pathlib,sys; sys.exit(1 if '${id}' in pathlib.Path('src/db.ts').read_text() else 0)"]
BEHAVIOR = [sys.executable, "-c", "import pathlib,sys; sys.exit(0 if 'loadUser' in pathlib.Path('src/db.ts').read_text() else 1)"]
CHECKS = [
    {"check_id": "exploit", "kind": "exploit", "argv": EXPLOIT, "timeout_seconds": 60},
    {"check_id": "behavior", "kind": "behavior", "argv": BEHAVIOR, "timeout_seconds": 60},
]


class ClaimsIsolatedJobDriver:
    """Real check results from the local driver, labelled with the removed level."""

    verification_class = "isolated_job"
    verification_level = "isolated_job"

    def __init__(self) -> None:
        self._inner = LocalSubprocessDriver()

    def execute(self, payload: dict[str, Any], deadline_seconds: int) -> dict[str, Any]:
        result = self._inner.execute(payload, deadline_seconds)
        for record in result.get("checks", []):
            for variant in ("baseline", "candidate"):
                outcome = record.get(variant)
                if isinstance(outcome, dict):
                    outcome["network_probes"] = {
                        target: {"reached": False, "detail": "TimeoutError", "endpoint": "x"}
                        for target in ("metadata", "internet", "dns")
                    }
                    outcome["job_execution"] = "exec-1"
        return result

    def runner_identity(self, payload: dict[str, Any]) -> dict[str, Any]:
        return {
            "image_digest": IMAGE_DIGEST,
            "network": "deny",
            "read_only_root": False,
            "runtime_class": "cloud-run-job",
            "environment_kind": "cloud-run-job",
            "job_executions": ["exec-1"],
        }

    def cancel(self, request_digest: str) -> None:
        return None


def test_the_level_is_no_longer_a_level():
    assert "isolated_job" not in VERIFICATION_LEVELS
    assert "isolated_job" not in SANDBOX_VERIFICATION_LEVELS
    assert "isolated_job" not in VERIFICATION_LEVEL_ORDER


def test_the_policy_flag_is_still_accepted_for_wire_compatibility(request_payload):
    request_payload["policy"]["allow_isolated_job_verification"] = False
    assert RepairRequest.model_validate(request_payload).policy.allow_isolated_job_verification is False


@pytest.mark.asyncio
@pytest.mark.parametrize("allow", [True, False])
async def test_evidence_claiming_the_removed_level_is_refused(request_payload, source, allow):
    request_payload["policy"]["sandbox_image_digest"] = IMAGE_DIGEST
    request_payload["policy"]["allow_development_verification"] = False
    request_payload["policy"]["allow_isolated_job_verification"] = allow
    request_payload["policy"]["verification_checks"] = CHECKS
    request_payload["policy"]["require_generated_regression_test"] = False
    request = RepairRequest.model_validate(request_payload)
    snapshot = Snapshot(request)
    bundle = build_patch_bundle(request, snapshot, [whole_file_change("src/db.ts", source, REPAIRED)], [])

    result = await Verifier(InProcessSandboxBroker(ClaimsIsolatedJobDriver())).verify(request, snapshot, bundle)

    assert result.status == "inconclusive"
    assert result.reason_code == "sandbox_evidence_invalid"
    assert result.verification_level == "none"
