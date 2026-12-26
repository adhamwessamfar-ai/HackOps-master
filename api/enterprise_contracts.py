"""
HackOps Enterprise Contracts & Security Primitives (M01–M07)
============================================================
Provides:
  - API-01: GET  /api/v1/assets/profile   (<500ms lookup, 422 on malformed)
  - API-03: POST /api/v1/findings         (strict verified-only gate, 422 on invalid, SARIF 2.1.0 export)
  - API-04: POST /api/v1/incidents        (Blue -> GRC correlation, BIA/ROI, MTTD/MTTC/MTTR)
  - Red Scope Allowlist Guardrail         (blocks out-of-scope targets before socket connection)
  - Blue ECS/OCSF Event Normalizer        (raw HTTP/host log -> unified ECS/OCSF JSON + MITRE mapping)
  - Protected-IP Containment Guard        (prevents isolating protected infrastructure IPs)
"""

from __future__ import annotations

import ipaddress
import re
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from flask import Blueprint, jsonify, request

from blue_defense_engine import EXERCISE_RUN_ID_HEADER, strip_exercise_run_id

enterprise_bp = Blueprint("enterprise_v1", __name__, url_prefix="/api/v1")

# ---------------------------------------------------------------------------
# In-memory Asset Registry (API-01), Findings (API-03), Incidents (API-04)
# ---------------------------------------------------------------------------

ASSET_PROFILES: Dict[str, Dict[str, Any]] = {
    "asset-dvwa-web-01": {
        "asset_id": "asset-dvwa-web-01",
        "hostname": "dvwa.hackops.local",
        "ip": "127.0.0.1",
        "port": 8080,
        "environment": "staging-range",
        "criticality": "high",
        "owner": "appsec-team",
        "business_unit": "e-commerce",
        "bia_hourly_downtime_usd": 4500.0,
        "bia_breach_cost_usd": 125000.0,
        "exposed_endpoints": ["/login.php", "/search.php", "/review.php", "/profile.php", "/upload.php"],
    },
    "asset-db-maria-01": {
        "asset_id": "asset-db-maria-01",
        "hostname": "db.hackops.local",
        "ip": "172.20.0.2",
        "port": 3306,
        "environment": "staging-range",
        "criticality": "critical",
        "owner": "data-platform",
        "business_unit": "core-data",
        "bia_hourly_downtime_usd": 9000.0,
        "bia_breach_cost_usd": 350000.0,
        "exposed_endpoints": ["tcp/3306"],
    },
}

PROTECTED_IPS = {"127.0.0.1", "10.0.0.1", "172.20.0.1", "::1"}

FINDINGS_STORE: List[Dict[str, Any]] = []
INCIDENTS_STORE: List[Dict[str, Any]] = []
CORRELATION_AUDIT_LOG: List[Dict[str, Any]] = []


# ---------------------------------------------------------------------------
# Red Team Scope Allowlist Guardrail (Pre-Socket Enforcement)
# ---------------------------------------------------------------------------

class ScopeGuardrail:
    """Blocks out-of-scope IPs/domains BEFORE any socket or HTTP call is made."""

    def __init__(
        self,
        allowed_hosts: Optional[set] = None,
        allowed_cidrs: Optional[List[str]] = None,
    ) -> None:
        self.allowed_hosts = allowed_hosts or {"localhost", "127.0.0.1", "dvwa.hackops.local", "hackops-target"}
        self.allowed_networks = [
            ipaddress.ip_network(c, strict=False)
            for c in (allowed_cidrs or ["127.0.0.0/8", "172.20.0.0/16"])
        ]
        self.audit_log: List[Dict[str, Any]] = []

    def check_target(self, target_url_or_host: str, exercise_run_id: Optional[str] = None) -> Tuple[bool, str]:
        parsed = urlparse(target_url_or_host if "://" in target_url_or_host else f"http://{target_url_or_host}")
        host = (parsed.hostname or "").strip().lower()

        allowed = False
        reason = "Host not in scope allowlist"

        if not host:
            reason = "Empty or unparseable target host"
        elif host in self.allowed_hosts:
            allowed = True
            reason = f"Host '{host}' explicitly in allowlist"
        else:
            try:
                ip_obj = ipaddress.ip_address(host)
                for net in self.allowed_networks:
                    if ip_obj in net:
                        allowed = True
                        reason = f"IP '{host}' inside allowed CIDR {net}"
                        break
                if not allowed:
                    reason = f"Blocked out-of-scope IP '{host}' before socket connection"
            except ValueError:
                reason = f"Blocked out-of-scope domain '{host}' before socket connection"

        entry = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "exercise_run_id": exercise_run_id,
            "target": target_url_or_host,
            "resolved_host": host,
            "allowed": allowed,
            "socket_opened": False,  # Always False when blocked; check runs pre-socket
            "reason": reason,
        }
        self.audit_log.append(entry)
        return allowed, reason


# ---------------------------------------------------------------------------
# Blue Team ECS/OCSF Normalizer + MITRE Mapping + Protected-IP Guard
# ---------------------------------------------------------------------------

def normalize_to_ecs_ocsf(raw_event: Dict[str, Any]) -> Dict[str, Any]:
    """
    Normalize a raw host/perimeter HTTP event into a unified ECS/OCSF-style JSON
    record while stripping X-Exercise-Run-ID from analytical fields.
    """
    sanitized, meta = strip_exercise_run_id(raw_event)
    payload = str(sanitized.get("payload") or "")
    path = str(sanitized.get("path") or sanitized.get("location") or "/")
    method = str(sanitized.get("method") or "GET").upper()
    status_code = int(sanitized.get("status_code") or 200)
    src_ip = str(sanitized.get("source_ip") or sanitized.get("src_ip") or "172.20.0.15")
    dst_host = str(sanitized.get("dest_host") or "dvwa.hackops.local")

    # Infer MITRE ATT&CK mapping from observed indicators
    mitre = {"tactic": "Reconnaissance", "technique_id": "T1595", "technique_name": "Active Scanning"}
    low = f"{path} {payload}".lower()
    if any(tok in low for tok in ("union select", "' or ", "information_schema", "sleep(")):
        mitre = {
            "tactic": "Initial Access",
            "technique_id": "T1190",
            "technique_name": "Exploit Public-Facing Application (SQLi)",
        }
    elif any(tok in low for tok in ("<script", "onerror=", "onload=", "javascript:")):
        mitre = {
            "tactic": "Execution",
            "technique_id": "T1059.007",
            "technique_name": "Command and Scripting Interpreter: JavaScript (XSS)",
        }
    elif any(tok in low for tok in ("../", "/etc/passwd", "php://filter", "whoami")):
        mitre = {
            "tactic": "Discovery",
            "technique_id": "T1083",
            "technique_name": "File and Directory Discovery / Traversal",
        }

    return {
        "schema": "ecs-ocsf-unified/1.0",
        "event": {
            "id": f"evt-{uuid.uuid4().hex[:10]}",
            "created": datetime.now(timezone.utc).isoformat(),
            "category": ["web", "intrusion_detection"],
            "kind": "event",
            "outcome": "failure" if status_code >= 400 else "success",
        },
        "source": {"ip": src_ip},
        "destination": {"domain": dst_host, "port": int(sanitized.get("dest_port") or 8080)},
        "http": {
            "request": {"method": method, "body_length": len(payload)},
            "response": {"status_code": status_code},
        },
        "url": {"path": path, "query": str(sanitized.get("query") or "")},
        "threat": {"framework": "MITRE ATT&CK", **mitre},
        "sanitization": {
            "exercise_run_id_stripped": meta["header_was_present"],
            "ml_feature_safe": True,
        },
    }


def check_protected_ip_block(target_ip: str, tier: str = "tier-1") -> Dict[str, Any]:
    """Prevent SOAR from isolating protected infrastructure IPs."""
    is_protected = target_ip.strip() in PROTECTED_IPS
    return {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "target_ip": target_ip,
        "requested_tier": tier,
        "protected_ip_blocked": is_protected,
        "action_allowed": not is_protected,
        "reason": (
            f"BLOCKED: {target_ip} is in PROTECTED_IPS allowlist; containment denied"
            if is_protected
            else f"ALLOWED: {target_ip} is not protected"
        ),
    }


# ---------------------------------------------------------------------------
# SARIF 2.1.0 Exporter (Red Multi-Step Chain Report)
# ---------------------------------------------------------------------------

def build_sarif_2_1_0(findings: List[Dict[str, Any]], exercise_run_id: Optional[str] = None) -> Dict[str, Any]:
    """Export strictly VERIFIED findings into a SARIF 2.1.0 report."""
    verified_only = [f for f in findings if f.get("verified") is True]
    rules = []
    results = []

    for f in verified_only:
        rule_id = f.get("cwe", "CWE-89")
        rules.append(
            {
                "id": rule_id,
                "name": f.get("title", "VerifiedVulnerability"),
                "shortDescription": {"text": f.get("title", "Verified vulnerability")},
                "properties": {
                    "cwe": rule_id,
                    "mitre_attack": f.get("mitre_attack", "T1190"),
                    "cvss_v3_score": f.get("cvss", 8.8),
                    "tags": ["security", rule_id, f.get("mitre_attack", "T1190")],
                },
            }
        )
        results.append(
            {
                "ruleId": rule_id,
                "level": "error" if float(f.get("cvss", 0)) >= 7.0 else "warning",
                "message": {"text": f.get("summary", f.get("title", "Verified exploit chain"))},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.get("target_uri", "/search.php")}
                        }
                    }
                ],
                "properties": {
                    "finding_id": f.get("finding_id"),
                    "asset_id": f.get("asset_id"),
                    "verified": True,
                    "verification_method": f.get("verification_method", "http_diff+sql_oracle"),
                    "cwe": rule_id,
                    "mitre_attack": f.get("mitre_attack", "T1190"),
                    "cvss_v3_score": f.get("cvss", 8.8),
                    "exercise_run_id": exercise_run_id or f.get("exercise_run_id"),
                    "chain_steps": f.get("chain_steps", []),
                },
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "HackOps-Red-Verifier",
                        "version": "1.0.0",
                        "rules": rules,
                    }
                },
                "properties": {
                    "exercise_run_id": exercise_run_id,
                    "unverified_findings_exported": 0,
                    "total_verified_findings": len(verified_only),
                },
                "results": results,
            }
        ],
    }


# ---------------------------------------------------------------------------
# API-01: GET /api/v1/assets/profile
# ---------------------------------------------------------------------------

@enterprise_bp.route("/assets/profile", methods=["GET"])
def api_01_asset_profile():
    t0 = time.perf_counter()
    asset_id = request.args.get("asset_id", "").strip()
    run_id = request.headers.get("X-Exercise-Run-ID")

    if not asset_id or not re.match(r"^[a-zA-Z0-9._-]{3,64}$", asset_id):
        return (
            jsonify(
                {
                    "error": "Unprocessable Entity",
                    "code": "API-01-VALIDATION",
                    "message": "Query parameter 'asset_id' is required and must match ^[a-zA-Z0-9._-]{3,64}$",
                }
            ),
            422,
        )

    profile = ASSET_PROFILES.get(asset_id)
    if not profile:
        return jsonify({"error": "Not Found", "asset_id": asset_id}), 404

    latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)
    CORRELATION_AUDIT_LOG.append(
        {
            "stage": "asset_profile_lookup",
            "api": "API-01",
            "exercise_run_id": run_id,
            "asset_id": asset_id,
            "latency_ms": latency_ms,
        }
    )
    resp = jsonify(
        {
            "api": "API-01",
            "exercise_run_id": run_id,
            "lookup_latency_ms": latency_ms,
            "profile": profile,
        }
    )
    if run_id:
        resp.headers["X-Exercise-Run-ID"] = run_id
    return resp, 200


# ---------------------------------------------------------------------------
# API-03: POST /api/v1/findings
# ---------------------------------------------------------------------------

@enterprise_bp.route("/findings", methods=["POST"])
def api_03_submit_finding():
    t0 = time.perf_counter()
    data = request.get_json(silent=True)
    run_id = request.headers.get("X-Exercise-Run-ID")

    if not isinstance(data, dict):
        return jsonify({"error": "Unprocessable Entity", "message": "JSON object body required"}), 422

    required = ("asset_id", "title", "cwe", "mitre_attack", "cvss", "verified", "chain_steps")
    missing = [k for k in required if k not in data]
    if missing:
        return (
            jsonify(
                {
                    "error": "Unprocessable Entity",
                    "code": "API-03-VALIDATION",
                    "missing_fields": missing,
                }
            ),
            422,
        )

    if data.get("verified") is not True:
        return (
            jsonify(
                {
                    "error": "Unprocessable Entity",
                    "code": "API-03-UNVERIFIED-REJECTED",
                    "message": "Only verified PoC findings (verified=true) may be exported.",
                }
            ),
            422,
        )

    try:
        cvss = float(data["cvss"])
        if not (0.0 <= cvss <= 10.0):
            raise ValueError()
    except (TypeError, ValueError):
        return jsonify({"error": "Unprocessable Entity", "message": "cvss must be a float in [0.0, 10.0]"}), 422

    if not isinstance(data.get("chain_steps"), list) or len(data["chain_steps"]) == 0:
        return jsonify({"error": "Unprocessable Entity", "message": "chain_steps must be a non-empty list"}), 422

    finding_id = f"fnd-{uuid.uuid4().hex[:8]}"
    record = {
        **data,
        "finding_id": finding_id,
        "cvss": cvss,
        "exercise_run_id": run_id,
        "recorded_at": datetime.now(timezone.utc).isoformat(),
    }
    FINDINGS_STORE.append(record)
    latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)

    CORRELATION_AUDIT_LOG.append(
        {
            "stage": "red_finding_export",
            "api": "API-03",
            "exercise_run_id": run_id,
            "finding_id": finding_id,
            "verified": True,
            "latency_ms": latency_ms,
        }
    )

    resp = jsonify(
        {
            "api": "API-03",
            "status": "accepted",
            "finding_id": finding_id,
            "exercise_run_id": run_id,
            "latency_ms": latency_ms,
            "sarif": build_sarif_2_1_0([record], exercise_run_id=run_id),
        }
    )
    if run_id:
        resp.headers["X-Exercise-Run-ID"] = run_id
    return resp, 201


# ---------------------------------------------------------------------------
# API-04: POST /api/v1/incidents (Blue -> GRC Webhook + BIA/ROI)
# ---------------------------------------------------------------------------

@enterprise_bp.route("/incidents", methods=["POST"])
def api_04_report_incident():
    t0 = time.perf_counter()
    data = request.get_json(silent=True)
    run_id = request.headers.get("X-Exercise-Run-ID")

    if not isinstance(data, dict):
        return jsonify({"error": "Unprocessable Entity", "message": "JSON object body required"}), 422

    required = ("asset_id", "alert_id", "severity", "xai", "mitre_attack")
    missing = [k for k in required if not data.get(k)]
    if missing:
        return (
            jsonify(
                {
                    "error": "Unprocessable Entity",
                    "code": "API-04-VALIDATION",
                    "missing_fields": missing,
                }
            ),
            422,
        )

    asset = ASSET_PROFILES.get(data["asset_id"])
    if not asset:
        return jsonify({"error": "Unprocessable Entity", "message": f"Unknown asset_id '{data['asset_id']}'"}), 422

    incident_id = f"inc-{uuid.uuid4().hex[:8]}"
    # GRC BIA / ROI calculation (avoided breach cost vs. containment cost)
    breach_cost = float(asset["bia_breach_cost_usd"])
    containment_cost = float(data.get("containment_cost_usd", 250.0))
    avoided_loss = round(breach_cost * 0.85, 2)
    roi_pct = round(((avoided_loss - containment_cost) / max(containment_cost, 1.0)) * 100.0, 1)

    record = {
        "incident_id": incident_id,
        "exercise_run_id": run_id,
        "asset_id": data["asset_id"],
        "alert_id": data["alert_id"],
        "severity": data["severity"],
        "mitre_attack": data["mitre_attack"],
        "xai": data["xai"],
        "containment_status": data.get("containment_status", "pending_approval"),
        "grc_bia_roi": {
            "bia_breach_cost_usd": breach_cost,
            "estimated_avoided_loss_usd": avoided_loss,
            "containment_cost_usd": containment_cost,
            "net_roi_percent": roi_pct,
        },
        "recorded_at": datetime.now(timezone.utc).isoformat(),
    }
    INCIDENTS_STORE.append(record)
    latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)

    CORRELATION_AUDIT_LOG.append(
        {
            "stage": "grc_incident_webhook",
            "api": "API-04",
            "exercise_run_id": run_id,
            "incident_id": incident_id,
            "alert_id": data["alert_id"],
            "latency_ms": latency_ms,
        }
    )

    resp = jsonify(
        {
            "api": "API-04",
            "status": "recorded",
            "incident_id": incident_id,
            "exercise_run_id": run_id,
            "latency_ms": latency_ms,
            "incident": record,
        }
    )
    if run_id:
        resp.headers["X-Exercise-Run-ID"] = run_id
    return resp, 201
