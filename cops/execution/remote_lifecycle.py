"""Strict remote control contracts and domain-separated supervisor observations."""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import uuid
from dataclasses import dataclass, field

from cops.evidence.canonical import canonical, decode_json, digest, timestamp

QUERY_SCHEMA = "cops.remote-run-query/v1"
OBSERVATION_SCHEMA = "cops.remote-run-observation/v1"
ATTESTED_OBSERVATION_SCHEMA = "cops.attested-remote-observation/v1"
ATTESTATION_SCHEMA = "cops.remote-observation-attestation/v1"
BINDING_KEYS = {"execution_id", "authorization_id", "plan_digest", "engagement_id", "worker_identity", "host", "execution_digest"}
_PROOF = object()


class RemoteLifecycleError(ValueError):
    """Content-free protocol rejection."""


def _uuid(value):
    if not isinstance(value, str):
        raise RemoteLifecycleError("invalid_execution_id")
    try:
        if str(uuid.UUID(value)) != value:
            raise ValueError
    except ValueError as exc:
        raise RemoteLifecycleError("invalid_execution_id") from exc


def validate_binding(binding):
    if not isinstance(binding, dict) or set(binding) != BINDING_KEYS:
        raise RemoteLifecycleError("invalid_run_binding")
    _uuid(binding["execution_id"])
    for key in ("authorization_id", "engagement_id", "worker_identity"):
        if not isinstance(binding[key], str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,127}", binding[key]):
            raise RemoteLifecycleError("invalid_run_binding")
    for key in ("plan_digest", "execution_digest"):
        if not isinstance(binding[key], str) or not re.fullmatch(r"[0-9a-f]{64}", binding[key]):
            raise RemoteLifecycleError("invalid_run_binding")
    if not isinstance(binding["host"], str) or not 1 <= len(binding["host"]) <= 255:
        raise RemoteLifecycleError("invalid_run_binding")
    return binding


def payload_binding(execution_id, authorization_id, plan, host, worker, timeout_seconds, max_output_bytes):
    payload = {"schema_version": "cops.remote-execution-request/v1", "authorization_id": authorization_id,
               "action_plan": plan.to_dict(), "timeout_seconds": float(timeout_seconds), "max_output_bytes": max_output_bytes}
    return validate_binding({"execution_id": execution_id, "authorization_id": authorization_id,
                             "plan_digest": plan.plan_digest, "engagement_id": plan.engagement_id,
                             "worker_identity": worker, "host": host, "execution_digest": digest(payload)})


def make_query(binding, operation, *, host, worker):
    document = {"protocol": "cops.remote-worker/v1", "request_id": str(uuid.uuid4()),
                "expected_host": host, "expected_worker_id": worker,
                "payload": {"schema_version": QUERY_SCHEMA, "operation": operation,
                            "binding": validate_binding(binding), "exchange_nonce": secrets.token_urlsafe(32)}}
    validate_query(document, host, worker)
    return document


def validate_query(document, host, worker):
    if not isinstance(document, dict) or set(document) != {
        "protocol", "request_id", "expected_host", "expected_worker_id", "payload"
    } or document["protocol"] != "cops.remote-worker/v1":
        raise RemoteLifecycleError("invalid_control_envelope")
    _uuid(document["request_id"])
    if document["expected_host"] != host or document["expected_worker_id"] != worker:
        raise RemoteLifecycleError("control_endpoint_mismatch")
    payload = document["payload"]
    if not isinstance(payload, dict) or set(payload) != {"schema_version", "operation", "binding", "exchange_nonce"}:
        raise RemoteLifecycleError("invalid_control_query")
    if payload["schema_version"] != QUERY_SCHEMA or payload["operation"] not in {"status", "cancel"}:
        raise RemoteLifecycleError("unsupported_control_query")
    if not isinstance(payload["exchange_nonce"], str) or not re.fullmatch(r"[A-Za-z0-9_-]{43}", payload["exchange_nonce"]):
        raise RemoteLifecycleError("invalid_control_nonce")
    binding = validate_binding(payload["binding"])
    if binding["host"] != host or binding["worker_identity"] != worker:
        raise RemoteLifecycleError("control_binding_mismatch")
    return payload


def validate_observation(observation, binding):
    fields = {"schema_version", "binding", "store_id", "incarnation", "revision", "state", "dispatch_started",
              "cancellation_requested", "authorized_run", "cleanup", "updated_at"}
    if not isinstance(observation, dict) or set(observation) != fields:
        raise RemoteLifecycleError("invalid_observation")
    if observation["schema_version"] != OBSERVATION_SCHEMA or observation["binding"] != binding:
        raise RemoteLifecycleError("observation_binding_mismatch")
    _uuid(observation["store_id"])
    _uuid(observation["incarnation"])
    if type(observation["revision"]) is not int or observation["revision"] < 0:
        raise RemoteLifecycleError("invalid_observation_revision")
    if observation["state"] not in {"not_found", "accepted", "running", "completed", "cancelled", "interrupted"}:
        raise RemoteLifecycleError("invalid_observation_state")
    if type(observation["dispatch_started"]) is not bool or type(observation["cancellation_requested"]) is not bool:
        raise RemoteLifecycleError("invalid_observation")
    if observation["state"] == "not_found" and observation["revision"] != 0:
        raise RemoteLifecycleError("invalid_observation_revision")
    if observation["state"] != "not_found" and observation["revision"] < 1:
        raise RemoteLifecycleError("invalid_observation_revision")
    if (observation["state"] == "completed") != isinstance(observation["authorized_run"], dict):
        raise RemoteLifecycleError("invalid_observation_result")
    if observation["state"] == "cancelled" and observation["dispatch_started"]:
        raise RemoteLifecycleError("invalid_cancellation_observation")
    if observation["authorized_run"] is not None and observation["state"] != "completed":
        raise RemoteLifecycleError("invalid_observation_result")
    cleanup = observation["cleanup"]
    if cleanup is not None:
        if not isinstance(cleanup, dict) or set(cleanup) != {"status", "receipt_digest", "sequence"}:
            raise RemoteLifecycleError("invalid_cleanup_observation")
        if (not isinstance(cleanup["status"], str) or type(cleanup["sequence"]) is not int or cleanup["sequence"] < 1
                or not isinstance(cleanup["receipt_digest"], str) or not re.fullmatch(r"[0-9a-f]{64}", cleanup["receipt_digest"])):
            raise RemoteLifecycleError("invalid_cleanup_observation")
    timestamp(observation["updated_at"])
    canonical(observation)


def attest_observation(request, response, *, key_id, key):
    validate_query(request, request["expected_host"], request["expected_worker_id"])
    if (set(response) != {"protocol", "request_id", "host", "worker_id", "payload"}
            or response["protocol"] != request["protocol"] or response["request_id"] != request["request_id"]
            or response["host"] != request["expected_host"] or response["worker_id"] != request["expected_worker_id"]):
        raise RemoteLifecycleError("invalid_control_response")
    observation = response["payload"]
    validate_observation(observation, request["payload"]["binding"])
    unsigned = {"schema_version": ATTESTATION_SCHEMA, "key_id": key_id,
                "query_digest": digest(request), "observation_digest": digest(observation)}
    signed = {"schema_version": ATTESTED_OBSERVATION_SCHEMA, "observation": observation,
              "attestation": {**unsigned, "mac": hmac.new(key, canonical(unsigned), hashlib.sha256).hexdigest()}}
    return {**response, "payload": signed}


@dataclass(frozen=True)
class VerifiedRemoteObservation:
    _encoded: bytes
    _proof: object = field(default=None, repr=False, compare=False)

    @property
    def is_verified(self):
        return self._proof is _PROOF

    @property
    def document(self):
        return decode_json(self._encoded)["observation"]

    def to_dict(self):
        return decode_json(self._encoded)


def verify_observation(payload, query, *, key_id, key):
    validate_query(query, query["expected_host"], query["expected_worker_id"])
    if (not isinstance(key, bytes) or len(key) != 32 or not isinstance(payload, dict)
            or set(payload) != {"schema_version", "observation", "attestation"}
            or payload["schema_version"] != ATTESTED_OBSERVATION_SCHEMA):
        raise RemoteLifecycleError("invalid_attested_observation")
    observation = payload["observation"]
    validate_observation(observation, query["payload"]["binding"])
    attestation = payload["attestation"]
    if not isinstance(attestation, dict) or set(attestation) != {"schema_version", "key_id", "query_digest", "observation_digest", "mac"}:
        raise RemoteLifecycleError("invalid_observation_attestation")
    expected = {"schema_version": ATTESTATION_SCHEMA, "key_id": key_id,
                "query_digest": digest(query), "observation_digest": digest(observation)}
    if {key: value for key, value in attestation.items() if key != "mac"} != expected:
        raise RemoteLifecycleError("observation_attestation_mismatch")
    mac = attestation["mac"]
    if (not isinstance(mac, str) or not re.fullmatch(r"[0-9a-f]{64}", mac)
            or not hmac.compare_digest(mac, hmac.new(key, canonical(expected), hashlib.sha256).hexdigest())):
        raise RemoteLifecycleError("observation_authentication_failed")
    return VerifiedRemoteObservation(canonical(payload), _PROOF)
