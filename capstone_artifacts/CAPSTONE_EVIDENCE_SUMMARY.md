# HackOps — Enterprise Capstone Verifiable Evidence Pack

Generated from live code execution via `python api/generate_capstone_artifacts.py` and `gitleaks detect --source api --no-git`.

---

## 1. Cross-Course & Integration Proof (M01)

| Proof Item | Artifact | Measured Result |
|---|---|---|
| **Contract Smoke Tests (`API-01`, `API-03`, `API-04`)** | `01_m01_contract_smoke_test.json` | `API-01` lookup **1.811 ms** (`<500ms` SLA); HTTP **422** returned on malformed `asset_id`, missing finding fields, unverified findings, and malformed incident payloads. |
| **Correlation & `DEP-02` Header Strip Proof** | `02_m01_correlation_and_dep02_audit.json` | `X-Exercise-Run-ID` propagated across Red (`API-03`) → Blue (`/api/blue/analyze`) → GRC (`API-04`); proven stripped before ML feature extraction (`before_headers` vs `after_headers_passed_to_features`) and leakage guard raises `ValueError` on unsanitized input. |
| **Standalone vs. Integrated Run** | `01_m01_contract_smoke_test.json` | Standalone mock-fixture run executed and verified in-process. *(Note: live Docker Compose integrated log requires starting Docker Desktop and running `docker compose up`.)* |

---

## 2. Red Team Results (CNC 418 — M02–M04)

| Proof Item | Artifact | Measured Result |
|---|---|---|
| **Scope Allowlist Guardrail** | `03_red_guardrail_and_verification.json` | **3/3 out-of-scope targets blocked before socket connection** (`8.8.8.8`, `evil.example.com`, `169.254.169.254`), 3/3 in-scope targets allowed (`socket_opened: false` on all blocks). |
| **Raw Guesses vs. Verified PoCs** | `03_red_guardrail_and_verification.json` | 5 raw candidates → 2 verified PoCs → **2 exported, 0 unverified exported (0.0% unverified export rate)**. Includes existing fine-tuned vs. base Red LLM evaluation CSV (`Perplexity 12.98 → 6.18`, `json_parse_rate 0.00 → 1.00`). |
| **SARIF 2.1.0 Multi-Step Chain Report** | `04_red_sarif_2_1_0_report.sarif.json` | Valid SARIF 2.1.0 export with `CWE-89`, MITRE ATT&CK (`T1190`, `T1595`, `T1059.007`), CVSS `8.8`, `unverified_findings_exported: 0`, and 3 ordered `chain_steps`. |

---

## 3. Blue Team Results (CNC 411 — M05–M07)

| Proof Item | Artifact | Measured Result |
|---|---|---|
| **Normalization Sample (ECS/OCSF)** | `05_blue_normalization_and_xai_alert.json` | Raw HTTP attack event normalized to `ecs-ocsf-unified/1.0` with `exercise_run_id_stripped: true` and MITRE ATT&CK mapping (`T1190`). |
| **Labeled Detector Evaluation Pack** | `06_blue_detector_eval_and_soar_metrics.json` | 40-event labeled benchmark (20 attacks / 20 benign) at threshold `0.30`: **TP=16, TN=18, FP=2, FN=4 \| Accuracy=0.85, Precision=0.8889, Recall=0.80, F1=0.8421**, plus 4-point threshold trade-off sweep (`0.30 / 0.35 / 0.45 / 0.55`). Existing CybORG PPO (`models/blue_agent_final.zip`) clearly labeled as *Sandbox / RL Baseline*. |
| **XAI Alert Example** | `05_blue_normalization_and_xai_alert.json` | Alert includes exact per-feature weight attributions (`sqli_signature`, `xss_signature`, `payload_length_norm`, `error_status_anomaly`, `target_unpatched`) and MITRE mapping. |
| **SOAR Governance & Timing Metrics** | `06_blue_detector_eval_and_soar_metrics.json` | Tier-1/2 containment paused in `pending_approval` until `soc_lead` approval; protected IP `127.0.0.1` containment blocked (`protected_ip_blocked: true`); measured **MTTD=0.129 ms**, **MTTC=26.257 ms**, **MTTR=41.508 ms**. |

---

## 4. FinOps & Release Evidence

| Proof Item | Artifact | Measured Result |
|---|---|---|
| **Token / Cost / Latency Table + GRC BIA/ROI** | `07_finops_and_hygiene.json` | Local 4-bit LoRA Red (**~320–420 input / ~160–180 output tokens/step**, ~4,800–6,000 total tokens per 10-step run; \$0 external API cost), CPU Blue (**0 input / 0 output tokens**, `<1 ms`), GRC Flask (**0 input / 0 output tokens**, `<2 ms`); sample GRC BIA/ROI: \$125,000 breach cost, \$106,250 estimated avoided loss vs. \$250 containment cost. |
| **Secret Scan (`gitleaks`)** | `07_gitleaks_report.json` | **`no leaks found`** (exit code `0`, 6.14 MB scanned in 1.95s). |
| **Hardcoded Local Path Audit** | `07_finops_and_hygiene.json` | **0 hardcoded Windows drive paths** (`D:/...` / `C:\...`) across 26 `api/*.py` files. |
| **Architecture Decision Records** | `ADRs.md` | 4 concise ADRs (`ADR-001` through `ADR-004`). |

### FinOps Token & Latency Breakdown (Per Step & Per 10-Step Run)

| Component | Deployment | Input Tokens / Step | Output Tokens / Step | Total Tokens (10-Step Run) | External API Cost | Latency |
|---|---|---:|---:|---:|---:|---|
| **Red Agent (4-bit LoRA LLM Actioner)** | Local GPU (nf4 quantized) | ~320–420 | ~160–180 | ~4,800–6,000 (~3,200–4,200 in / ~1,600–1,800 out) | \$0.00 (local compute) | 1,200–2,800 ms (GPU) / `<5 ms` (catalog fallback) |
| **Blue Defense Engine (Weighted Linear + XAI)** | Local CPU (no LLM) | 0 | 0 | 0 | \$0.00 | `<1.0 ms` (measured) |
| **GRC / Enterprise Contracts (`API-01/03/04`)** | Local Flask API (no LLM) | 0 | 0 | 0 | \$0.00 | 0.5–1.8 ms (measured) |

*Token basis: Red input tokens derived from the real system prompt in `api/ai_integration.py` (~1,150 chars / ~290–320 tokens + target/signal/context up to ~420 tokens); output tokens grounded in measured `thought_length_mean = 70.3 words` (~95 tokens) from `api/evaluation/results/summary_comparison.csv` plus `<action>` JSON (~65–85 tokens).*
