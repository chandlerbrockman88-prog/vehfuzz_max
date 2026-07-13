from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping

from carfuzz_client.online_testing.safety.authorization_profile import AuthorizationProfile


@dataclass(slots=True, frozen=True)
class SafetyDecision:
    allowed: bool
    reason: str


class SafetyGuard:
    """Static authorization checks for v0.2-v0.3 skeleton.

    This class decides whether a request or planned fuzz case is allowed to
    proceed to an adapter. It does not send anything.
    """

    def __init__(self, profile: AuthorizationProfile) -> None:
        self.profile = profile

    def check_replay_request(self, request: Mapping[str, Any]) -> SafetyDecision:
        mode = str(request.get("mode", "replay"))
        if mode != "replay":
            return SafetyDecision(False, f"replay request must use mode=replay, got {mode}")
        if not self.profile.mode_enabled("online_replay"):
            return SafetyDecision(False, "online_replay is disabled in authorization profile")
        return self._check_protocol_fields(request, check_mutation=False)

    def check_fuzz_case(self, fuzz_case: Mapping[str, Any]) -> SafetyDecision:
        if not self.profile.mode_enabled("controlled_fuzz"):
            return SafetyDecision(False, "controlled_fuzz is disabled by default")
        decision = self._check_protocol_fields(fuzz_case, check_mutation=True)
        if not decision.allowed:
            return decision
        mutation_type = str(fuzz_case.get("mutation_type", ""))
        if mutation_type in self.profile.forbidden_mutations:
            return SafetyDecision(False, f"mutation_type {mutation_type} is forbidden")
        if self.profile.allowed_mutations and mutation_type not in self.profile.allowed_mutations:
            return SafetyDecision(False, f"mutation_type {mutation_type} is not authorized")
        return SafetyDecision(True, "allowed")

    def _check_protocol_fields(self, item: Mapping[str, Any], check_mutation: bool) -> SafetyDecision:
        service_id = _normalize_hex(item.get("uds_service_id") or item.get("service_id"))
        did = _normalize_hex(item.get("uds_did") or item.get("did"))
        gatekeeper = self.profile.protocol_gatekeeper

        if service_id and service_id in gatekeeper.forbidden_uds_services:
            return SafetyDecision(False, f"UDS service {service_id} is forbidden")

        allowed_services = set(gatekeeper.allowed_uds_services)
        allowed_services.update(gatekeeper.conditionally_allowed_uds_services.keys())
        if service_id and allowed_services and service_id not in allowed_services:
            return SafetyDecision(False, f"UDS service {service_id} is not authorized")

        if did and did in self.profile.forbidden_dids:
            return SafetyDecision(False, f"UDS DID {did} is forbidden")

        if did and self.profile.allowed_dids and did not in self.profile.allowed_dids:
            return SafetyDecision(False, f"UDS DID {did} is not authorized")

        if check_mutation and not service_id:
            return SafetyDecision(False, "fuzz case must include uds_service_id/service_id")

        return SafetyDecision(True, "allowed")


def _normalize_hex(value: Any) -> str:
    if value is None:
        return ""
    text = str(value).strip()
    if not text:
        return ""
    if text.lower().startswith("0x"):
        return "0x" + text[2:].upper()
    return "0x" + text.upper()
