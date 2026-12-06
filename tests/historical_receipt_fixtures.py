"""Construct synthetic saved receipts without the retired execution runtime."""

import hashlib
import hmac
import json
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from cops.contracts import models
from cops.contracts.models import ActionPlan, LaboratoryEnvironment
from cops.evidence.canonical import canonical, digest
from cops.reporting.retest_execution import TrustedLaboratoryContext
from cops.stored_evidence.attestation import ATTESTED_AUTHORIZED_RUN_SCHEMA, SUPERVISOR_ATTESTATION_SCHEMA
from cops.stored_evidence.authorization import AuthorizationTrustStore, TrustedAuthorizationKey
from cops.stored_evidence.endpoints import SSHRemoteEndpointInventory, endpoint_identity
from cops.stored_evidence.laboratory import (
    LaboratoryCaseObservation,
    LaboratoryObservation,
    LaboratoryObservationTrustStore,
)
from cops.stored_evidence.reader import LaboratoryEvidenceStore
from cops.stored_evidence.remote_run import SSH_AUTHORIZED_RUN_SCHEMA

_FIXTURES = Path(models.__file__).with_name("fixtures")
_WORKER = "worker-fixture"
_HOST = "fixture.invalid"
_NONCE = "A" * 43
_REQUEST = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
_AUTH_KEY = b"a" * 32
_ATTESTATION_KEY = b"b" * 32
_BASELINE_DIGEST = "c" * 64
_ISSUED = "2026-10-02T10:00:00Z"
_FINISHED = "2026-10-02T10:05:30Z"
_CLEANED = "2026-10-02T10:05:31Z"
_OBSERVED = "2026-10-02T10:05:32Z"


def write_private(path, raw):
    path.write_bytes(raw)
    path.chmod(0o600)
    return path


def save_evidence(directory, kind, document):
    raw = canonical(document)
    sha256 = hashlib.sha256(raw).hexdigest()
    name = f"{kind}-{sha256}.json"
    write_private(directory / name, raw)
    return {"kind": kind, "path": name, "sha256": sha256, "byte_length": len(raw)}


def _fixture(name):
    return json.loads((_FIXTURES / f"valid_{name}.json").read_bytes())


def _saved_plan_and_authorization():
    engagement = _fixture("engagement")
    engagement["status"] = "active"
    engagement["scope"] = {"included_targets": [_HOST], "excluded_targets": []}
    engagement["rules_of_engagement"]["allowed_actions"] = ["read_fixture"]
    plan = ActionPlan.create(
        plan_id="plan-fixture",
        engagement_id=engagement["engagement_id"],
        scenario_id="COPS-E01.03-S01",
        specialist_id="cops-fixture-specialist",
        target=_HOST,
        operations=[
            {
                "step_id": "step-1",
                "tool": "fixture-reader",
                "tool_version": "1.0.0",
                "action": "read_fixture",
                "arguments": {},
                "timeout_seconds": 1,
            }
        ],
        limits={"max_duration_seconds": 1, "max_output_bytes": 4096, "egress_allowed": False},
        credential_references=[],
        created_at=_ISSUED,
    )
    auth = _fixture("execution_authorization")
    auth.update(
        action_plan_id=plan.plan_id,
        plan_digest=plan.plan_digest,
        authorized_until_utc="2026-10-02T11:00:00Z",
        bound_parameters={
            "action_plan": plan.approved_snapshot(include_digest=True),
            "worker_identity": _WORKER,
        },
    )
    unsigned = {name: value for name, value in auth.items() if name not in {"signature_digest", "status"}}
    auth["signature_digest"] = hmac.digest(_AUTH_KEY, canonical(unsigned), "sha256").hex()
    return engagement, plan, auth


def _endpoint_inventory(directory):
    known_hosts = write_private(directory / "known_hosts", b"fixture.invalid ssh-ed25519 Zml4dHVyZS1waW4=\n")
    key = write_private(directory / "endpoint.key", _ATTESTATION_KEY.hex().encode("ascii"))
    inventory = {
        "schema_version": SSHRemoteEndpointInventory.SCHEMA_VERSION,
        "workers": [
            {
                "host": _HOST,
                "port": 22,
                "worker_id": _WORKER,
                "username": "fixture",
                "remote_command": ["fixture-only"],
                "known_hosts_path": str(known_hosts),
                "attestation_key_id": "fixture-attestation",
                "attestation_key_path": str(key),
            }
        ],
    }
    return SSHRemoteEndpointInventory.from_file(write_private(directory / "endpoints.json", canonical(inventory)))


def _saved_exchange(plan, auth, endpoint):
    result = _fixture("run_result_success")
    result.update(
        result_id="res-fixture",
        plan_id=plan.plan_id,
        worker_identity=_WORKER,
        status_details={"summary": "Saved synthetic control observation"},
        artifacts=[],
    )
    cleanup = {
        "schema_version": "cops.cleanup-receipt/v1",
        "receipt_id": "cln-fixture",
        "plan_id": plan.plan_id,
        "engagement_id": plan.engagement_id,
        "worker_identity": _WORKER,
        "status": "not_required",
        "created_at": _FINISHED,
        "completed_at": _CLEANED,
        "cleaned_effects": [],
        "unresolved_effects": [],
        "evidence_hash": "a" * 64,
    }
    approval = {
        "authorization_id": auth["authorization_id"],
        "authorization_digest": digest(auth),
        "action_plan_id": plan.plan_id,
        "plan_digest": plan.plan_digest,
        "engagement_id": plan.engagement_id,
        "worker_identity": _WORKER,
        "target": _HOST,
    }
    run = {
        "schema_version": SSH_AUTHORIZED_RUN_SCHEMA,
        "result": result,
        "cleanup_receipt": cleanup,
        "approval_receipt": approval,
    }
    identity = endpoint_identity(endpoint)
    attestation = {
        "schema_version": SUPERVISOR_ATTESTATION_SCHEMA,
        "key_id": endpoint.attestation_key_id,
        "claims": {
            **approval,
            "request_id": _REQUEST,
            "exchange_nonce": _NONCE,
            "host": _HOST,
            "action_plan_digest": digest(plan.to_dict()),
            "timeout_seconds": 1,
            "max_output_bytes": 4096,
            "result_digest": digest(result),
            "receipt_digest": digest(approval),
            "cleanup_receipt_digest": digest(cleanup),
            "endpoint_identity_digest": digest(identity),
        },
    }
    attestation["mac"] = hmac.digest(_ATTESTATION_KEY, canonical(attestation), "sha256").hex()
    exchange = {
        "request_id": _REQUEST,
        "exchange_nonce": _NONCE,
        "worker_identity": _WORKER,
        "authorization_id": auth["authorization_id"],
        "action_plan": plan.to_dict(),
        "timeout_seconds": 1,
        "max_output_bytes": 4096,
        "endpoint_host": _HOST,
        "attestation_key_id": endpoint.attestation_key_id,
        "endpoint_identity": identity,
        "response_payload": {
            "schema_version": ATTESTED_AUTHORIZED_RUN_SCHEMA,
            "authorized_run": run,
            "attestation": attestation,
        },
    }
    return exchange, run


def _observation_evidence(directory, plan, authorization_id, result_id, case_type):
    environment = LaboratoryEnvironment.from_dict(
        {
            "schema_version": "cops.laboratory-environment/v1",
            "environment_id": "env-lab-fixture",
            "environment_type": "container",
            "status": "verified",
            "platform": {"os": "linux", "distribution": "fixture", "architecture": "arm64", "runtime": "fixture"},
            "tool_matrix": {},
            "isolation": {
                "isolation_type": "container_unprivileged",
                "network_isolated": True,
                "egress_restricted": True,
                "verification_status": "verified",
            },
            "canary": {
                "canary_id": "canary-fixture",
                "canary_token": "synthetic-fixture",
                "location": "fixture",
                "verified": True,
            },
            "reset_configuration": {
                "strategy": "container_recreate",
                "reproducible": True,
                "expected_baseline_digest": _BASELINE_DIGEST,
            },
            "owner": _WORKER,
            "created_at": _ISSUED,
            "updated_at": _ISSUED,
        }
    )
    key = Ed25519PrivateKey.from_private_bytes(b"c" * 32)
    key_id = "fixture-observation"
    trust_doc = {
        "schema_version": "cops.laboratory-observation-trust-store/v1",
        "keys": [
            {
                "worker_identity": _WORKER,
                "key_id": key_id,
                "algorithm": "ed25519",
                "public_key_hex": key.public_key().public_bytes_raw().hex(),
            }
        ],
    }
    trust = LaboratoryObservationTrustStore.from_file(
        write_private(directory / "observations.json", canonical(trust_doc))
    )
    observation_identity = {
        "environment_id": environment.environment_id,
        "worker_identity": _WORKER,
        "request_nonce": _NONCE,
        "key_id": key_id,
        "signature": "",
    }
    pre = LaboratoryObservation(
        **observation_identity,
        isolation_type="container_unprivileged",
        network_isolated=True,
        egress_restricted=True,
        canary_digest=hashlib.sha256(b"synthetic-fixture").hexdigest(),
        baseline_digest=_BASELINE_DIGEST,
        observed_at="2026-10-02T10:04:59Z",
    ).unsigned()
    post = LaboratoryCaseObservation(
        **observation_identity,
        authorization_id=authorization_id,
        plan_digest=plan.plan_digest,
        result_id=result_id,
        result_finished_at=_FINISHED,
        observed_at=_OBSERVED,
        canary_token_detected=case_type == "positive",
        control_blocked=case_type == "remediated",
    ).unsigned()
    for receipt in (pre, post):
        receipt["signature"] = key.sign(canonical(receipt)).hex()
    return environment, trust, pre, post


def create_saved_receipt(root, *, case_type="remediated"):
    root = root.resolve()
    classification = {"positive": "success", "remediated": "remediated"}[case_type]
    engagement, plan, auth = _saved_plan_and_authorization()
    auth_trust = AuthorizationTrustStore(
        [
            TrustedAuthorizationKey(
                auth["signing_key_id"],
                auth["operator"],
                _AUTH_KEY,
                valid_from="2026-10-01T00:00:00Z",
                valid_until="2026-10-04T00:00:00Z",
            )
        ]
    )
    endpoints = _endpoint_inventory(root)
    exchange, run = _saved_exchange(plan, auth, endpoints.resolve(_WORKER))
    result = run["result"]
    result_id = result["result_id"]
    cleanup = run["cleanup_receipt"]
    environment, obs_trust, pre, post = _observation_evidence(
        root, plan, auth["authorization_id"], result_id, case_type
    )
    finding = {"baseline_finding_id": "find-fixture", "asset_id": "fixture-asset"}
    bundle = {
        "schema_version": "cops.laboratory-retest-evidence/v1",
        "environment_id": environment.environment_id,
        "case_type": case_type,
        "classification_status": classification,
        "action_plan": plan.to_dict(),
        "action_plan_sha256": plan.plan_digest,
        "authorization": auth,
        "supervisor_exchange": exchange,
        "authorized_run": run,
        "observation": post,
        "cleanup_receipt": cleanup,
        **finding,
    }
    evidence_dir = root / "saved"
    evidence_dir.mkdir(mode=0o700)
    cleanup_sidecar = {
        "result_id": result_id,
        "authorization_id": auth["authorization_id"],
        "plan_digest": plan.plan_digest,
        "dispatch_request_id": _REQUEST,
        "worker_cleanup_receipt": cleanup,
        "cleanup_status": result["cleanup_status"],
    }
    sidecars = [
        save_evidence(evidence_dir, "pre-execution-observation", pre),
        save_evidence(evidence_dir, "run-result", run),
        save_evidence(evidence_dir, "cleanup-receipt", cleanup_sidecar),
    ]
    journal = {
        "attempt_id": "fixture-attempt",
        "result_id": result_id,
        "environment_id": environment.environment_id,
        "state": "classified",
        "payload": {
            "durable_evidence": sidecars[:1],
            "plan_digest": plan.plan_digest,
            "plan_id": plan.plan_id,
            "authorization_id": auth["authorization_id"],
            "case_type": case_type,
            "dispatch_request_id": _REQUEST,
            "operator_pre_execution_observation": pre,
        },
        "result": {
            "case_type": case_type,
            "status": classification,
            "observed_case_type": case_type,
            "cleanup_receipt_digest": sidecars[-1]["sha256"],
            "run_result": result,
            "details": {
                "durable_evidence": sidecars,
                "operator_pre_execution_observation": pre,
                "operator_case_observation": post,
                "terminal_journaled_at": "2026-10-02T10:05:33Z",
                "retest_execution_bundle": dict(bundle),
                **finding,
            },
        },
    }
    bundle["case_journal_record"] = journal
    store = LaboratoryEvidenceStore(evidence_dir)
    verification = {
        "trust_store": auth_trust,
        "endpoint_inventory": endpoints,
        "observation_trust_store": obs_trust,
        "engagement": engagement,
        "finding_id": finding["baseline_finding_id"],
        "asset_id": finding["asset_id"],
        "trusted_context": TrustedLaboratoryContext(environment, plan, _HOST, "synthetic independent baseline"),
        "trusted_terminal_journal_record_digest": digest(journal),
        "previously_consumed_authorization_ids": [],
        "evidence_store": store,
    }
    return bundle, sidecars, verification
