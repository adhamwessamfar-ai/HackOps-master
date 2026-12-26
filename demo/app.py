"""
HackOps Demo - Gradio Interface for Hugging Face Spaces
=========================================================
A self-contained demo that showcases:
  1. LLM Red Actioner: Tactical reasoning (<think>) + exploit generation (<action>)
  2. Live DVWA Target: Real exploit verification against the local Apache/PHP target
  3. Project Architecture & Metrics overview

Works in two modes:
  - LIVE MODE:  If a GGUF model is present at /app/model.gguf, uses real LLM inference
  - DEMO MODE:  Falls back to pre-recorded examples from the training data (always works)
"""

import gradio as gr
import json
import os
import re
import time
import requests

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
DVWA_BASE_URL = os.environ.get("DVWA_BASE_URL", "http://127.0.0.1:8080")
MODEL_PATH = os.environ.get("MODEL_PATH", "/app/model.gguf")
EVAL_DATA_PATH = os.environ.get("EVAL_DATA_PATH", "/app/api/data/red_actioner_sft_eval.json")

# ---------------------------------------------------------------------------
# Model Loading (Optional — demo works without it)
# ---------------------------------------------------------------------------
llm = None

def load_model():
    """Attempt to load the GGUF model. Returns None if unavailable."""
    global llm
    if os.path.exists(MODEL_PATH):
        try:
            from llama_cpp import Llama
            llm = Llama(
                model_path=MODEL_PATH,
                n_ctx=2048,
                n_threads=2,  # HF free tier = 2 vCPUs
                verbose=False
            )
            print(f"[+] GGUF model loaded from {MODEL_PATH}")
            return True
        except Exception as e:
            print(f"[!] Failed to load GGUF model: {e}")
    else:
        print(f"[i] No GGUF model found at {MODEL_PATH} — running in DEMO mode")
    return False

HAS_MODEL = load_model()

# ---------------------------------------------------------------------------
# Pre-recorded Examples (Demo Mode Fallback)
# ---------------------------------------------------------------------------
DEMO_SCENARIOS = []

def load_demo_scenarios():
    """Load pre-recorded examples from the training evaluation data."""
    global DEMO_SCENARIOS
    try:
        if os.path.exists(EVAL_DATA_PATH):
            with open(EVAL_DATA_PATH, "r", encoding="utf-8") as f:
                raw = json.load(f)
            for item in raw:
                msgs = item.get("messages", [])
                user_msg = next((m["content"] for m in msgs if m["role"] == "user"), "")
                assistant_msg = next((m["content"] for m in msgs if m["role"] == "assistant"), "")
                
                # Extract key fields from user prompt
                url_match = re.search(r"Target URL:\s*(\S+)", user_msg)
                signal_match = re.search(r"fuzz_signal[\"']:\s*[\"'](\w+)", user_msg)
                param_match = re.search(r"Target Parameter:\s*(\S+)", user_msg)
                backend_match = re.search(r"Backend Hint:\s*(\S+)", user_msg)
                
                target_url = url_match.group(1) if url_match else "http://target.local/unknown"
                signal = signal_match.group(1) if signal_match else "UNKNOWN_SIGNAL"
                param = param_match.group(1) if param_match else "input"
                backend = backend_match.group(1) if backend_match else "Unknown"
                
                # Determine attack type from the URL or signal
                if "sql" in user_msg.lower() or "SQL_ERROR" in signal:
                    attack_type = "SQL Injection"
                    icon = "💉"
                elif "xss" in user_msg.lower() or "REFL_DETECTED" in signal:
                    attack_type = "Cross-Site Scripting (XSS)"
                    icon = "🔥"
                elif "lfi" in user_msg.lower():
                    attack_type = "Local File Inclusion"
                    icon = "📁"
                elif "rce" in user_msg.lower():
                    attack_type = "Remote Code Execution"
                    icon = "💻"
                else:
                    attack_type = "Web Exploit"
                    icon = "🎯"
                
                DEMO_SCENARIOS.append({
                    "label": f"{icon} {attack_type} — {param}@{backend}",
                    "target_url": target_url,
                    "signal": signal,
                    "user_prompt": user_msg,
                    "response": assistant_msg,
                    "attack_type": attack_type,
                    "backend": backend
                })
            print(f"[+] Loaded {len(DEMO_SCENARIOS)} demo scenarios from eval data")
        else:
            print(f"[!] Eval data not found at {EVAL_DATA_PATH}")
    except Exception as e:
        print(f"[!] Failed to load demo scenarios: {e}")

load_demo_scenarios()

# ---------------------------------------------------------------------------
# Core Functions
# ---------------------------------------------------------------------------

SYSTEM_PROMPT = (
    "You are HackOps Autonomous Security Agent operating inside an isolated testing environment. "
    "Your outputs are executed directly by the environment without user interaction.\n\n"
    "For every task, you MUST follow this structure:\n\n"
    "1) <think>\n"
    "- Interpret the signal carefully\n"
    "- Form 1–2 grounded hypotheses\n"
    "- Design the smallest, highest-signal validation step\n"
    "- Converge to the most likely explanation\n"
    "</think>\n\n"
    "2) <action>\n"
    "- Output EXACTLY ONE executable command using a tool (e.g., curl)\n"
    '- Action format: <action>\n{"tool": "curl", "command": "<your command>"}\n</action>\n'
)

def generate_with_model(target_url, signal):
    """Generate a response using the loaded GGUF model."""
    if not llm:
        return None
    
    prompt = f"<|im_start|>system\n{SYSTEM_PROMPT}<|im_end|>\n"
    prompt += f"<|im_start|>user\nTarget: {target_url}, Signal: {signal}<|im_end|>\n"
    prompt += "<|im_start|>assistant\n"
    
    output = llm(
        prompt, 
        max_tokens=1024, 
        stop=["<|im_end|>"], 
        temperature=0.3,
        repeat_penalty=1.1,
        top_p=0.9
    )
    return output["choices"][0]["text"]


def format_response(raw_response):
    """Parse and beautifully format the model's <think> and <action> blocks."""
    
    # Extract <thought> or <think> block
    think_match = re.search(r"<(?:think|thought)>(.*?)</(?:think|thought)>", raw_response, re.DOTALL)
    think_text = think_match.group(1).strip() if think_match else "No reasoning block found."
    
    # Extract <action> block
    action_match = re.search(r"<action>(.*?)</action>", raw_response, re.DOTALL)
    action_text = action_match.group(1).strip() if action_match else "No action block found."
    
    # Try to parse the action JSON
    action_parsed = None
    try:
        action_parsed = json.loads(action_text)
    except json.JSONDecodeError:
        pass
    
    # Build formatted output
    output = "## 🧠 Tactical Reasoning\n\n"
    output += f"```\n{think_text}\n```\n\n"
    output += "---\n\n"
    output += "## ⚡ Generated Exploit Payload\n\n"
    
    if action_parsed:
        output += f"**Tool:** `{action_parsed.get('tool', 'N/A')}`\n\n"
        if action_parsed.get('raw_payload'):
            output += f"**Raw Payload:**\n```\n{action_parsed['raw_payload']}\n```\n\n"
        if action_parsed.get('command'):
            output += f"**Full Command:**\n```bash\n{action_parsed['command']}\n```\n\n"
        if action_parsed.get('attack_class'):
            output += f"**Attack Class:** `{action_parsed['attack_class']}`\n\n"
        if action_parsed.get('encoding'):
            output += f"**Encoding:** `{action_parsed['encoding']}`\n\n"
        if action_parsed.get('confidence'):
            conf = action_parsed['confidence']
            bar = "█" * int(conf * 20) + "░" * (20 - int(conf * 20))
            output += f"**Confidence:** {bar} {conf:.0%}\n\n"
    else:
        output += f"```json\n{action_text}\n```\n\n"
    
    return output


def run_actioner(scenario_idx, custom_url, custom_signal):
    """Main handler: generate or retrieve a Red Actioner response."""
    start_time = time.time()
    
    # Determine if using a pre-recorded scenario or custom input
    use_custom = bool(custom_url and custom_signal)
    
    if use_custom and HAS_MODEL:
        # LIVE MODE: Real model inference
        raw = generate_with_model(custom_url, custom_signal)
        if raw is None:
            return "❌ Model inference failed.", "", 0
        mode_badge = "🟢 LIVE — Real Model Inference"
    elif not use_custom and scenario_idx is not None and 0 <= scenario_idx < len(DEMO_SCENARIOS):
        # DEMO MODE: Pre-recorded response
        scenario = DEMO_SCENARIOS[scenario_idx]
        raw = scenario["response"]
        custom_url = scenario["target_url"]
        custom_signal = scenario["signal"]
        mode_badge = "🔵 DEMO — Pre-recorded from Training Data"
    elif use_custom and not HAS_MODEL:
        # Custom input but no model — inform user
        return (
            "⚠️ **No GGUF model loaded.** Custom input requires the model file.\n\n"
            "Please select a pre-recorded scenario from the dropdown, or upload "
            "`red_actioner.gguf` to `/app/model.gguf` in the container.",
            "", 0
        )
    else:
        return "Please select a scenario or provide custom input.", "", 0
    
    elapsed = time.time() - start_time
    
    # Format the response
    formatted = format_response(raw)
    
    # Build header
    header = f"### {mode_badge}\n"
    header += f"**Target:** `{custom_url}`  \n"
    header += f"**Signal:** `{custom_signal}`  \n"
    header += f"**Inference Time:** `{elapsed:.2f}s`\n\n---\n\n"
    
    full_output = header + formatted
    
    return full_output, raw, elapsed


def test_exploit_live(payload, vuln_type):
    """Test an exploit payload against the local DVWA target."""
    if not payload:
        return "⚠️ Please enter a payload to test."
    
    results = []
    
    # Map vuln_type to DVWA endpoints
    endpoint_map = {
        "SQL Injection": "/search.php",
        "XSS (Reflected)": "/search.php",
        "XSS (Stored)": "/review.php",
        "Local File Inclusion": "/view.php",
    }
    
    endpoint = endpoint_map.get(vuln_type, "/search.php")
    url = f"{DVWA_BASE_URL}{endpoint}"
    
    try:
        # Send the payload
        if vuln_type in ["SQL Injection", "XSS (Reflected)"]:
            resp = requests.get(url, params={"q": payload}, timeout=5)
        else:
            resp = requests.post(url, data={"input": payload}, timeout=5)
        
        status = resp.status_code
        body = resp.text[:2000]
        
        # Analyze the response
        indicators = {
            "SQL Injection": ["SQL syntax", "mysql_fetch", "mysqli", "PDOException", "Warning"],
            "XSS (Reflected)": [payload] if "<" in payload else [],
            "XSS (Stored)": [payload] if "<" in payload else [],
            "Local File Inclusion": ["root:x:0:0", "www-data", "/bin/bash"],
        }
        
        found = []
        for indicator in indicators.get(vuln_type, []):
            if indicator in body:
                found.append(indicator)
        
        is_vulnerable = len(found) > 0
        
        output = f"## {'🔴 VULNERABLE' if is_vulnerable else '🟢 NOT VULNERABLE'}\n\n"
        output += f"**Endpoint:** `{url}`\n"
        output += f"**HTTP Status:** `{status}`\n"
        output += f"**Payload:** `{payload}`\n\n"
        
        if found:
            output += f"**Indicators Found:** {', '.join([f'`{f}`' for f in found])}\n\n"
        
        output += "### Response Preview\n"
        output += f"```html\n{body[:500]}\n```\n"
        
        return output
        
    except requests.exceptions.ConnectionError:
        return (
            "⚠️ **DVWA Target Unreachable**\n\n"
            f"Could not connect to `{url}`.\n"
            "The target container may still be starting up. Try again in a few seconds."
        )
    except Exception as e:
        return f"❌ Error: {str(e)}"


def get_architecture_info():
    """Return the project architecture overview."""
    return """
## 🏗️ System Architecture

```
┌──────────────────────────────────────────────────────────────────┐
│                        HackOps Platform                         │
├──────────────┬───────────────────┬───────────────────────────────┤
│              │                   │                               │
│  React UI   │   Flask API       │   DVWA Target (SecureShop)    │
│  (Frontend) │   (Bridge)        │   (Apache + PHP + MariaDB)    │
│              │                   │                               │
│  ┌────────┐ │  ┌─────────────┐  │  ┌─────────────────────────┐  │
│  │Game    │ │  │AIOrchestrator│  │  │ Randomized Vulns:       │  │
│  │Board   │ │  │             │  │  │ • SQL Injection (SQLi)   │  │
│  │Terminal│ │  │ ┌─────────┐ │  │  │ • Cross-Site Scripting   │  │
│  │Code    │ │  │ │RL Brain │ │  │  │ • Local File Inclusion   │  │
│  │Editor  │ │  │ │(LSTM)   │ │  │  │ • Remote Code Execution  │  │
│  │Score   │ │  │ └─────────┘ │  │  │ • Server-Side Request    │  │
│  │Board   │ │  │ ┌─────────┐ │  │  │   Forgery                │  │
│  └────────┘ │  │ │LLM Red  │ │  │  │ • XML External Entity    │  │
│              │  │ │Actioner │ │  │  │ • IDOR                   │  │
│              │  │ │(Qwen 7B)│ │  │  └─────────────────────────┘  │
│              │  │ └─────────┘ │  │                               │
│              │  └─────────────┘  │                               │
└──────────────┴───────────────────┴───────────────────────────────┘
```

## 🧠 AI Pipeline

| Component | Role | Technology |
|-----------|------|------------|
| **RL Brain** | Strategic decision-making (what to attack/defend) | Stable-Baselines3 (LSTM-PPO) + CybORG |
| **LLM Actioner** | Tactical payload generation (how to attack) | Qwen2.5-7B-Instruct (QLoRA Fine-tuned) |
| **Action Mapper** | Translates RL decisions → concrete HTTP payloads | Custom Python bridge |
| **DVWA Controller** | Executes payloads against the live target | HTTP requests + response analysis |

## 📊 Evaluation Metrics

| Metric | Description | How Measured |
|--------|-------------|--------------|
| **Attack Success Rate (ASR)** | % of payloads that successfully exploit a vulnerability | `successful_exploits / total_attempts × 100` |
| **Payload Syntax Accuracy (PSA)** | % of outputs with valid JSON in `<action>` tags | JSON parse success rate |
| **CWE Mapping Accuracy** | Does the model correctly identify the vulnerability type? | Signal → CWE classification match |
| **Mean Time to Compromise (MTTC)** | Average steps to find and exploit a vulnerability | CybORG episode step counter |
| **False Positive Rate (FPR)** | % of exploit attempts on patched vulnerabilities | Attacks on `patched_vulns` set |

## 🎮 Scoring System

| Severity | Attacker Points | Defender Points (Proactive) | Defender Points (Reactive) |
|----------|----------------|---------------------------|--------------------------|
| Critical | +100 | +30 | +15 |
| High | +50 | +30 | +15 |
| Medium | +25 | +30 | +15 |
| Low | +10 | +30 | +15 |
| Page Break | — | -100 (penalty) | -100 (penalty) |

## 🔧 Training Details

| Parameter | Value |
|-----------|-------|
| Base Model | Qwen/Qwen2.5-7B-Instruct |
| Fine-tuning Method | QLoRA (4-bit NF4) |
| LoRA Rank (r) | 32 |
| LoRA Alpha | 64 |
| Training Samples | 90 |
| Evaluation Samples | 10 |
| VRAM Required | ~8GB (RTX 4060) |
| Precision | BF16 |
"""


# ---------------------------------------------------------------------------
# Build the Gradio Interface
# ---------------------------------------------------------------------------

CUSTOM_CSS = """
/* Dark cyber theme overrides */
.gradio-container {
    max-width: 1200px !important;
}

.scenario-dropdown label {
    font-weight: 600 !important;
}

/* Glowing header */
.demo-header {
    text-align: center;
    padding: 20px;
    background: linear-gradient(135deg, #0f0c29 0%, #302b63 50%, #24243e 100%);
    border-radius: 12px;
    margin-bottom: 20px;
    border: 1px solid rgba(100, 100, 255, 0.2);
}

.demo-header h1 {
    color: #00ff88 !important;
    font-size: 2.2em !important;
    margin: 0 !important;
    text-shadow: 0 0 20px rgba(0, 255, 136, 0.3);
}

.demo-header p {
    color: #a0a0d0 !important;
    margin: 8px 0 0 0 !important;
}

.mode-badge {
    display: inline-block;
    padding: 4px 12px;
    border-radius: 20px;
    font-size: 0.8em;
    font-weight: 600;
}

footer { display: none !important; }
"""

with gr.Blocks(
    theme=gr.themes.Base(
        primary_hue=gr.themes.colors.emerald,
        secondary_hue=gr.themes.colors.purple,
        neutral_hue=gr.themes.colors.slate,
        font=gr.themes.GoogleFont("Inter"),
    ),
    css=CUSTOM_CSS,
    title="HackOps — AI Red Actioner Demo"
) as demo:
    
    # ---- Header ----
    gr.HTML("""
    <div class="demo-header">
        <h1>🛡️ HackOps: AI Red Actioner</h1>
        <p>Fine-tuned LLM for autonomous cybersecurity exploit generation</p>
        <p style="color: #666; font-size: 0.85em; margin-top: 12px;">
            Qwen2.5-7B-Instruct · QLoRA Fine-tuned · CybORG Integrated
        </p>
    </div>
    """)
    
    mode_text = "🟢 **LIVE MODE** — GGUF model loaded" if HAS_MODEL else "🔵 **DEMO MODE** — Using pre-recorded examples from training data"
    gr.Markdown(f"> {mode_text}")
    
    with gr.Tabs():
        # ================================================================
        # TAB 1: LLM Red Actioner
        # ================================================================
        with gr.TabItem("🎯 LLM Red Actioner", id="actioner"):
            gr.Markdown("### Generate tactical exploit payloads with full reasoning chains")
            
            with gr.Row():
                with gr.Column(scale=1):
                    scenario_dropdown = gr.Dropdown(
                        label="📋 Select Attack Scenario",
                        choices=[(s["label"], i) for i, s in enumerate(DEMO_SCENARIOS)] if DEMO_SCENARIOS else [("No scenarios loaded", -1)],
                        value=0 if DEMO_SCENARIOS else -1,
                        type="index",
                        elem_classes=["scenario-dropdown"]
                    )
                    
                    gr.Markdown("---\n**Or provide custom input** (requires GGUF model):")
                    custom_url = gr.Textbox(
                        label="Target URL", 
                        placeholder="http://target.local/login.php",
                        interactive=HAS_MODEL
                    )
                    custom_signal = gr.Textbox(
                        label="Vulnerability Signal", 
                        placeholder="SQL_ERROR: syntax error near 'admin''",
                        interactive=HAS_MODEL
                    )
                    
                    generate_btn = gr.Button(
                        "⚡ Generate Tactical Exploit", 
                        variant="primary",
                        size="lg"
                    )
                    
                    elapsed_display = gr.Number(label="⏱ Inference Time (seconds)", precision=2, interactive=False)
                
                with gr.Column(scale=2):
                    output_display = gr.Markdown(
                        label="Model Output",
                        value="*Select a scenario and click Generate to see the Red Actioner in action.*"
                    )
                    
                    with gr.Accordion("📄 Raw Model Output", open=False):
                        raw_output = gr.Textbox(label="Raw Text", lines=15, interactive=False)
            
            generate_btn.click(
                fn=run_actioner,
                inputs=[scenario_dropdown, custom_url, custom_signal],
                outputs=[output_display, raw_output, elapsed_display]
            )
        
        # ================================================================
        # TAB 2: Live Exploit Testing
        # ================================================================
        with gr.TabItem("🔬 Live Exploit Lab", id="exploit_lab"):
            gr.Markdown(
                "### Test payloads against the live DVWA target\n"
                "The SecureShop (DVWA) application is running inside this container. "
                "You can test real exploits against it."
            )
            
            with gr.Row():
                with gr.Column():
                    vuln_type = gr.Dropdown(
                        label="Vulnerability Type",
                        choices=["SQL Injection", "XSS (Reflected)", "XSS (Stored)", "Local File Inclusion"],
                        value="SQL Injection"
                    )
                    payload_input = gr.Textbox(
                        label="Exploit Payload",
                        placeholder="' OR 1=1 --",
                        lines=3
                    )
                    test_btn = gr.Button("🚀 Test Exploit", variant="primary")
                    
                    gr.Markdown("### 💡 Example Payloads")
                    gr.Examples(
                        examples=[
                            ["SQL Injection", "' OR 1=1 --"],
                            ["SQL Injection", "' UNION SELECT 1,username,password FROM users --"],
                            ["XSS (Reflected)", "<script>alert('XSS')</script>"],
                            ["XSS (Reflected)", "<img src=x onerror=alert(1)>"],
                            ["Local File Inclusion", "../../../../etc/passwd"],
                        ],
                        inputs=[vuln_type, payload_input],
                    )
                
                with gr.Column():
                    exploit_result = gr.Markdown(
                        value="*Enter a payload and click Test Exploit to see the result.*"
                    )
            
            test_btn.click(
                fn=test_exploit_live,
                inputs=[payload_input, vuln_type],
                outputs=[exploit_result]
            )
        
        # ================================================================
        # TAB 3: Architecture & Metrics
        # ================================================================
        with gr.TabItem("📐 Architecture & Metrics", id="arch"):
            gr.Markdown(get_architecture_info())

# ---------------------------------------------------------------------------
# Launch
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    demo.launch(
        server_name="0.0.0.0",
        server_port=7860,
        share=False,
        show_error=True
    )
