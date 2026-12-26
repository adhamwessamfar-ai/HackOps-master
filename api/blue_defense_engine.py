"""
Blue Defense Engine (Zero-Retraining)
=====================================
Companion detection, XAI, evaluation, and containment-gating engine for the
HackOps Blue Agent. Designed to wrap CybORG's RandomDefenseAgent or TrainedAgent
without modifying or retraining the 60-dim RL policy.

Core guarantees:
  1. Strips `X-Exercise-Run-ID` (case-insensitive) BEFORE feature extraction
     to prevent exercise-ID / label leakage.
  2. Uses an intrinsic weighted-linear feature scorer to emit a deterministic
     feature-weight/XAI explanation string per alert and maintain ONE running
     confusion matrix per session/run.
  3. Gates Tier-1 (soft) and Tier-2 (hard) isolation actions behind an explicit
     `require_isolation_approval` flag (default True).
"""

from __future__ import annotations

import copy
import re
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple


# Header name that MUST be stripped prior to feature extraction
EXERCISE_RUN_ID_HEADER = "x-exercise-run-id"

_RAW_HEADER_LINE_RE = re.compile(
    r"(?im)^[ \t]*x-exercise-run-id[ \t]*:[^\r\n]*(?:\r?\n|$)"
)
_INLINE_HEADER_RE = re.compile(
    r"(?i)x-exercise-run-id\s*[:=]\s*[^\s;,&\"']+"
)


def strip_exercise_run_id(event: Dict[str, Any]) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """
    Remove `X-Exercise-Run-ID` from an incoming event BEFORE feature extraction.

    Returns
    -------
    (sanitized_event, stripped_meta)
        sanitized_event : deep-copied event guaranteed free of X-Exercise-Run-ID
        stripped_meta   : evaluation-only metadata containing the stripped value
    """
    sanitized = copy.deepcopy(event) if isinstance(event, dict) else {}
    exercise_run_id: Optional[str] = None
    header_was_present = False

    # 1. Strip from `headers` dict (case-insensitive)
    headers = sanitized.get("headers")
    if isinstance(headers, dict):
        clean_headers: Dict[str, Any] = {}
        for k, v in headers.items():
            if str(k).strip().lower() == EXERCISE_RUN_ID_HEADER:
                exercise_run_id = str(v)
                header_was_present = True
            else:
                clean_headers[k] = v
        sanitized["headers"] = clean_headers

    # 2. Strip if passed as a top-level key
    for key in list(sanitized.keys()):
        if str(key).strip().lower().replace("_", "-") == EXERCISE_RUN_ID_HEADER:
            if exercise_run_id is None:
                exercise_run_id = str(sanitized[key])
            header_was_present = True
            del sanitized[key]

    # 3. Strip from raw request/header text fields if present
    for text_field in ("raw_request", "raw_headers", "details"):
        val = sanitized.get(text_field)
        if isinstance(val, str) and "x-exercise-run-id" in val.lower():
            header_was_present = True
            cleaned = _RAW_HEADER_LINE_RE.sub("", val)
            cleaned = _INLINE_HEADER_RE.sub("", cleaned)
            sanitized[text_field] = cleaned

    stripped_meta = {
        "exercise_run_id": exercise_run_id,
        "header_was_present": header_was_present,
    }
    return sanitized, stripped_meta


def _assert_no_exercise_id_leak(sanitized_event: Dict[str, Any]) -> None:
    """Defensive boundary check ensuring X-Exercise-Run-ID never enters features."""
    headers = sanitized_event.get("headers")
    if isinstance(headers, dict):
        for k in headers.keys():
            if str(k).strip().lower() == EXERCISE_RUN_ID_HEADER:
                raise ValueError(
                    "Leakage violation: X-Exercise-Run-ID reached feature extraction!"
                )
    for k in sanitized_event.keys():
        if str(k).strip().lower().replace("_", "-") == EXERCISE_RUN_ID_HEADER:
            raise ValueError(
                "Leakage violation: X-Exercise-Run-ID top-level key reached feature extraction!"
            )


class ConfusionMatrix:
    """Single running binary confusion matrix (attack vs. benign) per run/session."""

    def __init__(self) -> None:
        self.tp: int = 0
        self.fp: int = 0
        self.tn: int = 0
        self.fn: int = 0

    def update(self, actual_attack: bool, predicted_attack: bool) -> str:
        """Record one labeled prediction and return its cell name ('TP'|'FP'|'TN'|'FN')."""
        if actual_attack and predicted_attack:
            self.tp += 1
            return "TP"
        if not actual_attack and predicted_attack:
            self.fp += 1
            return "FP"
        if not actual_attack and not predicted_attack:
            self.tn += 1
            return "TN"
        self.fn += 1
        return "FN"

    def to_dict(self) -> Dict[str, Any]:
        total = self.tp + self.fp + self.tn + self.fn
        accuracy = (self.tp + self.tn) / total if total > 0 else 0.0
        precision = self.tp / (self.tp + self.fp) if (self.tp + self.fp) > 0 else 0.0
        recall = self.tp / (self.tp + self.fn) if (self.tp + self.fn) > 0 else 0.0
        f1 = (
            2.0 * precision * recall / (precision + recall)
            if (precision + recall) > 0
            else 0.0
        )
        return {
            "tp": self.tp,
            "fp": self.fp,
            "tn": self.tn,
            "fn": self.fn,
            "total": total,
            "matrix": [[self.tn, self.fp], [self.fn, self.tp]],
            "accuracy": round(accuracy, 4),
            "precision": round(precision, 4),
            "recall": round(recall, 4),
            "f1": round(f1, 4),
        }


class WeightedFeatureDetector:
    """
    Zero-training, intrinsically explainable weighted-linear HTTP/event detector.

    Score: S = min(1.0, sum(w_i * f_i)) where f_i in [0.0, 1.0].
    """

    DEFAULT_WEIGHTS: Dict[str, float] = {
        "sqli_signature": 0.34,
        "xss_signature": 0.30,
        "traversal_rce_signature": 0.16,
        "payload_length_norm": 0.07,
        "error_status_anomaly": 0.05,
        "request_burst_rate": 0.04,
        "target_unpatched": 0.04,
    }

    SQLI_PATTERNS = [
        re.compile(r"(?i)('\s*or\s*'?\d+'?\s*=\s*'?\d+)"),
        re.compile(r"(?i)\bunion\s+(all\s+)?select\b"),
        re.compile(r"(?i)(--|#|/\*)\s*$"),
        re.compile(r"(?i)\b(information_schema|sleep\s*\(|benchmark\s*\(|waitfor\s+delay)\b"),
        re.compile(r"(?i);\s*(select|drop|insert|update|delete)\b"),
    ]

    XSS_PATTERNS = [
        re.compile(r"(?i)<\s*script\b"),
        re.compile(r"(?i)\bon(error|load|click|mouseover|focus)\s*="),
        re.compile(r"(?i)javascript\s*:"),
        re.compile(r"(?i)<\s*(svg|img|iframe|body)\b[^>]*="),
        re.compile(r"(?i)alert\s*\("),
    ]

    TRAVERSAL_RCE_PATTERNS = [
        re.compile(r"(\.\./|\.\.\\){2,}"),
        re.compile(r"(?i)(/etc/passwd|/etc/shadow|php://filter)"),
        re.compile(r"(?i)(;\s*cat\b|\|\s*whoami\b|\$\(|`id`)"),
    ]

    def __init__(
        self,
        weights: Optional[Dict[str, float]] = None,
        alert_threshold: float = 0.45,
        tier1_threshold: float = 0.55,
        tier2_threshold: float = 0.80,
    ) -> None:
        self.weights = dict(weights or self.DEFAULT_WEIGHTS)
        self.alert_threshold = alert_threshold
        self.tier1_threshold = tier1_threshold
        self.tier2_threshold = tier2_threshold

    @staticmethod
    def _pattern_score(text: str, patterns: List[re.Pattern]) -> float:
        if not text:
            return 0.0
        hits = sum(1 for p in patterns if p.search(text))
        if hits == 0:
            return 0.0
        # 1 hit -> 0.75, 2+ hits -> 1.0
        return min(1.0, 0.5 + 0.25 * hits)

    def extract_features(
        self,
        sanitized_event: Dict[str, Any],
        unpatched_locations: Optional[set] = None,
        recent_burst_count: int = 0,
    ) -> Dict[str, float]:
        """
        Extract normalized features in [0, 1] strictly from a sanitized event.
        Raises ValueError if X-Exercise-Run-ID leaked into sanitized_event.
        """
        _assert_no_exercise_id_leak(sanitized_event)

        payload = str(sanitized_event.get("payload") or "")
        path = str(
            sanitized_event.get("path")
            or sanitized_event.get("location")
            or sanitized_event.get("url")
            or ""
        )
        query = str(sanitized_event.get("query") or "")
        combined_input = f"{path} {query} {payload}".strip()

        sqli_score = self._pattern_score(combined_input, self.SQLI_PATTERNS)
        xss_score = self._pattern_score(combined_input, self.XSS_PATTERNS)
        traversal_rce_score = self._pattern_score(
            combined_input, self.TRAVERSAL_RCE_PATTERNS
        )

        # Payload length & special-character density
        special_chars = sum(1 for c in payload if c in "'\"<>;&|()$`\\")
        payload_len_norm = min(1.0, (len(payload) / 80.0) * 0.5 + (special_chars / 6.0) * 0.5) if payload else 0.0

        # HTTP status / error signal
        status_code = sanitized_event.get("status_code")
        error_anomaly = 0.0
        if isinstance(status_code, int) and status_code >= 400:
            error_anomaly = 1.0 if status_code >= 500 else 0.6
        elif sanitized_event.get("error"):
            error_anomaly = 0.8

        # Burst rate normalized (0..1 over >=5 recent events)
        burst_norm = min(1.0, max(0.0, float(recent_burst_count) / 5.0))

        # Target unpatched exposure
        unpatched = 0.0
        if unpatched_locations:
            norm_path = path.lstrip("/")
            if path in unpatched_locations or norm_path in unpatched_locations or f"/{norm_path}" in unpatched_locations:
                unpatched = 1.0

        return {
            "sqli_signature": round(sqli_score, 4),
            "xss_signature": round(xss_score, 4),
            "traversal_rce_signature": round(traversal_rce_score, 4),
            "payload_length_norm": round(payload_len_norm, 4),
            "error_status_anomaly": round(error_anomaly, 4),
            "request_burst_rate": round(burst_norm, 4),
            "target_unpatched": round(unpatched, 4),
        }

    def score_and_explain(
        self,
        features: Dict[str, float],
        header_stripped: bool = True,
    ) -> Dict[str, Any]:
        """Compute linear score, isolation tier, contributions, and XAI string."""
        contributions: Dict[str, float] = {}
        raw_score = 0.0
        for feat_name, weight in self.weights.items():
            f_val = float(features.get(feat_name, 0.0))
            contrib = weight * f_val
            contributions[feat_name] = round(contrib, 4)
            raw_score += contrib

        score = round(min(1.0, raw_score), 4)
        is_alert = score >= self.alert_threshold

        if score >= self.tier2_threshold:
            tier = "tier-2"
        elif score >= self.tier1_threshold:
            tier = "tier-1"
        else:
            tier = "tier-0"

        # Sort active contributors descending for concise XAI string
        active_parts = []
        for feat_name, contrib in sorted(
            contributions.items(), key=lambda kv: kv[1], reverse=True
        ):
            if contrib > 0.0:
                w = self.weights[feat_name]
                f_val = features.get(feat_name, 0.0)
                active_parts.append(f"{feat_name}=+{contrib:.3f} (w={w:.2f}*f={f_val:.2f})")

        contrib_str = ", ".join(active_parts) if active_parts else "none"
        cmp_op = ">=" if is_alert else "<"
        sanitize_note = "X-Exercise-Run-ID stripped" if header_stripped else "no X-Exercise-Run-ID"
        xai_string = (
            f"XAI[score={score:.3f} {cmp_op} {self.alert_threshold:.3f} | {tier}]: "
            f"{contrib_str} | {sanitize_note}"
        )

        return {
            "score": score,
            "is_alert": is_alert,
            "tier": tier,
            "features": features,
            "weights": dict(self.weights),
            "contributions": contributions,
            "xai": xai_string,
        }


@dataclass
class PendingIsolation:
    """Represents a Tier-1 or Tier-2 isolation action gated by approval."""

    isolation_id: str
    alert_id: str
    tier: str  # 'tier-1' | 'tier-2'
    target: str
    action_name: str
    xai: str
    status: str = "pending_approval"  # pending_approval | approved_and_executed | rejected | auto_executed
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    decided_at: Optional[str] = None
    decided_by: Optional[str] = None
    execution_result: Optional[Dict[str, Any]] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "isolation_id": self.isolation_id,
            "alert_id": self.alert_id,
            "tier": self.tier,
            "target": self.target,
            "action_name": self.action_name,
            "xai": self.xai,
            "status": self.status,
            "created_at": self.created_at,
            "decided_at": self.decided_at,
            "decided_by": self.decided_by,
            "execution_result": self.execution_result,
        }


class BlueDefenseEngine:
    """
    Stateful per-session Blue Defense Engine:
      - Strips X-Exercise-Run-ID before feature extraction
      - Emits alerts with per-alert feature-weight XAI strings
      - Maintains ONE confusion matrix for the session/run
      - Gates Tier-1 and Tier-2 isolation behind `require_isolation_approval`
    """

    def __init__(
        self,
        require_isolation_approval: bool = True,
        detector: Optional[WeightedFeatureDetector] = None,
    ) -> None:
        self.require_isolation_approval: bool = bool(require_isolation_approval)
        self.detector: WeightedFeatureDetector = detector or WeightedFeatureDetector()
        self.confusion_matrix: ConfusionMatrix = ConfusionMatrix()
        self.alerts: List[Dict[str, Any]] = []
        self.isolations: Dict[str, PendingIsolation] = {}
        self._recent_timestamps: List[float] = []
        self._processed_log_cursor: int = 0

    def set_approval_flag(self, require_approval: bool) -> bool:
        self.require_isolation_approval = bool(require_approval)
        return self.require_isolation_approval

    def _compute_recent_burst(self, window_seconds: float = 15.0) -> int:
        now = time.time()
        self._recent_timestamps = [
            ts for ts in self._recent_timestamps if (now - ts) <= window_seconds
        ]
        self._recent_timestamps.append(now)
        return len(self._recent_timestamps)

    @staticmethod
    def _isolation_action_for_tier(tier: str) -> Optional[str]:
        if tier == "tier-1":
            return "soft_isolate_route_or_session"
        if tier == "tier-2":
            return "hard_isolate_endpoint_or_container"
        return None

    def process_event(
        self,
        raw_event: Dict[str, Any],
        actual_attack: Optional[bool] = None,
        unpatched_locations: Optional[set] = None,
        isolation_executor: Optional[Callable[[Dict[str, Any]], Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        """
        Process one telemetry/HTTP event end-to-end:
          1. Strip X-Exercise-Run-ID before feature extraction
          2. Extract features & score with intrinsic XAI string
          3. Update the single running confusion matrix (when ground truth is known)
          4. If alert triggers Tier-1/2 isolation, gate behind `require_isolation_approval`
        """
        # 1. Leakage-prevention boundary
        sanitized_event, stripped_meta = strip_exercise_run_id(raw_event)

        # 2. Feature extraction & weighted scoring
        burst_count = self._compute_recent_burst()
        features = self.detector.extract_features(
            sanitized_event,
            unpatched_locations=unpatched_locations,
            recent_burst_count=burst_count,
        )
        scored = self.detector.score_and_explain(
            features,
            header_stripped=stripped_meta["header_was_present"],
        )

        # 3. Single confusion matrix update (if ground truth is supplied)
        cm_outcome: Optional[str] = None
        if actual_attack is not None:
            cm_outcome = self.confusion_matrix.update(
                actual_attack=bool(actual_attack),
                predicted_attack=bool(scored["is_alert"]),
            )

        target = str(
            sanitized_event.get("path")
            or sanitized_event.get("location")
            or sanitized_event.get("url")
            or "unknown"
        )

        alert_record: Optional[Dict[str, Any]] = None
        isolation_record: Optional[Dict[str, Any]] = None

        if scored["is_alert"]:
            alert_id = f"alert-{uuid.uuid4().hex[:8]}"
            alert_record = {
                "alert_id": alert_id,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "target": target,
                "score": scored["score"],
                "tier": scored["tier"],
                "xai": scored["xai"],
                "feature_contributions": scored["contributions"],
                "header_stripped": stripped_meta["header_was_present"],
                "cm_outcome": cm_outcome,
            }
            self.alerts.append(alert_record)

            # 4. Tier-1 / Tier-2 isolation gating
            action_name = self._isolation_action_for_tier(scored["tier"])
            if action_name is not None:
                isolation_id = f"iso-{uuid.uuid4().hex[:8]}"
                iso = PendingIsolation(
                    isolation_id=isolation_id,
                    alert_id=alert_id,
                    tier=scored["tier"],
                    target=target,
                    action_name=action_name,
                    xai=scored["xai"],
                )
                if self.require_isolation_approval:
                    # Gate: hold in pending queue; do NOT execute
                    iso.status = "pending_approval"
                else:
                    # Approval gate explicitly disabled -> execute immediately
                    exec_payload = {
                        "type": "isolation",
                        "tier": iso.tier,
                        "action_name": iso.action_name,
                        "location": iso.target,
                        "isolation_id": iso.isolation_id,
                        "alert_id": iso.alert_id,
                    }
                    if isolation_executor is not None:
                        iso.execution_result = isolation_executor(exec_payload)
                    else:
                        iso.execution_result = {
                            "success": True,
                            "message": f"Executed {iso.tier} ({iso.action_name}) on {iso.target}",
                        }
                    iso.status = "auto_executed"
                    iso.decided_at = datetime.now(timezone.utc).isoformat()
                    iso.decided_by = "auto_policy"

                self.isolations[isolation_id] = iso
                isolation_record = iso.to_dict()

        return {
            "sanitized_header_stripped": stripped_meta["header_was_present"],
            "score": scored["score"],
            "is_alert": scored["is_alert"],
            "tier": scored["tier"],
            "xai": scored["xai"],
            "features": features,
            "cm_outcome": cm_outcome,
            "confusion_matrix": self.confusion_matrix.to_dict(),
            "alert": alert_record,
            "isolation": isolation_record,
            "require_isolation_approval": self.require_isolation_approval,
        }

    def approve_isolation(
        self,
        isolation_id: str,
        approved: bool = True,
        approver: str = "operator",
        isolation_executor: Optional[Callable[[Dict[str, Any]], Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        """Approve or reject a queued Tier-1/2 isolation action."""
        iso = self.isolations.get(isolation_id)
        if iso is None:
            return {"success": False, "message": f"Isolation '{isolation_id}' not found"}

        if iso.status != "pending_approval":
            return {
                "success": False,
                "message": f"Isolation '{isolation_id}' is already '{iso.status}'",
                "isolation": iso.to_dict(),
            }

        iso.decided_at = datetime.now(timezone.utc).isoformat()
        iso.decided_by = approver

        if not approved:
            iso.status = "rejected"
            iso.execution_result = {"success": False, "message": "Rejected by operator"}
            return {"success": True, "isolation": iso.to_dict()}

        exec_payload = {
            "type": "isolation",
            "tier": iso.tier,
            "action_name": iso.action_name,
            "location": iso.target,
            "isolation_id": iso.isolation_id,
            "alert_id": iso.alert_id,
        }
        if isolation_executor is not None:
            iso.execution_result = isolation_executor(exec_payload)
        else:
            iso.execution_result = {
                "success": True,
                "message": f"Approved and executed {iso.tier} ({iso.action_name}) on {iso.target}",
            }
        iso.status = "approved_and_executed"
        return {"success": True, "isolation": iso.to_dict()}

    def ingest_session_logs(
        self,
        dvwa_activity_logs: List[Dict[str, Any]],
        unpatched_locations: Optional[set] = None,
        isolation_executor: Optional[Callable[[Dict[str, Any]], Dict[str, Any]]] = None,
    ) -> List[Dict[str, Any]]:
        """
        Incrementally ingest unread entries from `session.dvwa_activity_logs`.
        Infers ground truth (`actual_attack`) from log `type`/`action_type`
        ('exploit' -> True; 'scan'/'login'/'benign'/'patch' -> False).
        """
        results: List[Dict[str, Any]] = []
        if not dvwa_activity_logs:
            return results

        new_entries = dvwa_activity_logs[self._processed_log_cursor :]
        self._processed_log_cursor = len(dvwa_activity_logs)

        for entry in new_entries:
            if not isinstance(entry, dict):
                continue
            ev_type = str(entry.get("type") or entry.get("action_type") or "").lower()
            if ev_type == "patch" or ev_type == "isolation":
                # Skip Blue's own defensive actions from attack-detection scoring
                continue

            actual_attack: Optional[bool] = None
            if "actual_attack" in entry:
                actual_attack = bool(entry["actual_attack"])
            elif ev_type == "exploit":
                actual_attack = True
            elif ev_type in ("scan", "login", "benign", "normal", "browse"):
                actual_attack = False

            res = self.process_event(
                raw_event=entry,
                actual_attack=actual_attack,
                unpatched_locations=unpatched_locations,
                isolation_executor=isolation_executor,
            )
            results.append(res)

        return results

    def get_status(self) -> Dict[str, Any]:
        """Return consolidated Blue defense status with ONE confusion matrix."""
        pending = [
            iso.to_dict()
            for iso in self.isolations.values()
            if iso.status == "pending_approval"
        ]
        completed = [
            iso.to_dict()
            for iso in self.isolations.values()
            if iso.status != "pending_approval"
        ]
        return {
            "require_isolation_approval": self.require_isolation_approval,
            "confusion_matrix": self.confusion_matrix.to_dict(),
            "alerts_count": len(self.alerts),
            "alerts": list(self.alerts),
            "pending_isolations": pending,
            "completed_isolations": completed,
        }
