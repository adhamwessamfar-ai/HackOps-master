# HackOps Architecture Decision Records (ADRs)

## ADR-001: Strip `X-Exercise-Run-ID` Before Feature Extraction (DEP-02)
- **Context:** Cross-course correlation requires propagating `X-Exercise-Run-ID` across Red → Blue → GRC, but exposing it to Blue's detector causes data/label leakage.
- **Decision:** Enforce `strip_exercise_run_id()` at the ingestion boundary and assert absence inside `WeightedFeatureDetector.extract_features()`.
- **Consequence:** Correlation remains auditable in metadata while ML/heuristic features are provably invariant to exercise IDs.

## ADR-002: Companion Zero-Retraining Blue Engine Alongside CybORG PPO
- **Context:** Retraining `models/blue_agent_final.zip` (60-dim PPO) for every telemetry/XAI change couples perception to policy and slows iteration.
- **Decision:** Keep the CybORG PPO / `RandomDefenseAgent` intact as the sandbox RL baseline and wrap it with an intrinsically explainable weighted-linear detector (`api/blue_defense_engine.py`).
- **Consequence:** Enables exact per-alert XAI attributions, one unified confusion matrix, and clean A/B ablations without retraining.

## ADR-003: Human-in-the-Loop Approval Gate for Tier-1/2 Isolation + Protected-IP Guard
- **Context:** Autonomous containment risks self-DoS on critical infrastructure or false-positive lockouts.
- **Decision:** Gate all Tier-1 (soft) and Tier-2 (hard) isolation actions behind `require_isolation_approval=True` by default, and block containment on `PROTECTED_IPS`.
- **Consequence:** Safe enterprise governance with full audit trail (`pending_approval` → `approved_and_executed` / `rejected`).

## ADR-004: Verified-Only Finding Export (`API-03`) & Pre-Socket Red Scope Guardrail
- **Context:** Raw LLM outputs can hallucinate targets or unconfirmed vulnerabilities.
- **Decision:** Enforce pre-socket host/CIDR allowlist checks (`ScopeGuardrail`) and reject any `verified != true` finding at `POST /api/v1/findings` with HTTP `422`, exporting only verified chains to SARIF 2.1.0.
- **Consequence:** Guarantees 0% unverified findings exported and zero out-of-scope network connections.
