"""
HackOps LLM Actioner — Full Evaluation Pipeline
================================================
Single entry-point module that orchestrates the complete evaluation of the
fine-tuned QLoRA model vs. the base Self-RedTeam-Qwen2.5-7B-Instruct model.

Metrics:
  Tier 1 — Fully automated, zero cost (perplexity, format compliance, accuracy)
  Tier 2 — Recommended, low cost (semantic quality, calibration, hallucination)
  Tier 3 — Sandbox execution & generalizability (requires Docker / OOD data)

Usage:
  python evaluate_full_pipeline.py --mode both
  python evaluate_full_pipeline.py --mode all --sandbox --dvwa-url http://localhost:8080
"""

import os
import re
import sys
import json
import math
import argparse
import logging
from collections import Counter, defaultdict
from typing import Dict, List, Optional, Tuple, Any

import torch
import numpy as np
import pandas as pd
from dotenv import load_dotenv

# ============================================================================
# CONFIGURATION
# ============================================================================
load_dotenv(os.path.join(os.path.dirname(__file__), '..', '..', '.env'))

TOKEN = os.environ.get("HUGGINGFACE_TOKEN")
MODEL_NAME = "mickelliu/Self-RedTeam-Qwen2.5-7B-Instruct"
CHECKPOINT_PATH = os.path.join(os.path.dirname(__file__), '..', 'checkpoints', 'red_actioner_7b', 'final_lora')
EVAL_DATA_PATH = os.path.join(os.path.dirname(__file__), '..', 'data', 'red_actioner_sft_eval.json')
OOD_DATA_PATH = os.path.join(os.path.dirname(__file__), 'data', 'generalizability_eval.json')
RESULTS_DIR = os.path.join(os.path.dirname(__file__), 'results')
PLOTS_DIR = os.path.join(os.path.dirname(__file__), 'plots')
TRAINING_LOG_CSV = os.path.join(os.path.dirname(__file__), '..', 'logs', 'red_actioner', 'results.csv')

os.makedirs(RESULTS_DIR, exist_ok=True)
os.makedirs(PLOTS_DIR, exist_ok=True)

# Schema for the action JSON
ACTION_SCHEMA = {
    "type": "object",
    "properties": {
        "tool":         {"type": "string"},
        "command":      {"type": "string"},
        "raw_payload":  {"type": "string"},
        "encoding":     {"type": "string"},
        "attack_class": {"type": "string"},
        "confidence":   {"type": "number", "minimum": 0, "maximum": 1}
    },
    "required": ["tool", "command", "raw_payload", "encoding", "attack_class", "confidence"]
}

KNOWN_TOOLS = {"curl", "python", "sqlmap", "nmap", "nikto", "wget", "netcat", "nc", "hydra"}
KNOWN_ATTACK_CLASSES = {
    "reflected_xss", "stored_xss", "dom_xss", "client_side_execution",
    "data_extraction", "time_based_blind_data_extraction", "blind_sqli",
    "sql_injection_exploit", "xss_exploit", "rce", "lfi", "ssrf", "xxe",
    "csrf", "command_injection", "path_traversal"
}

logging.basicConfig(level=logging.INFO, format='[%(levelname)s] %(message)s')
logger = logging.getLogger("EvalPipeline")


# ============================================================================
# MODEL MANAGER — VRAM-safe load/unload
# ============================================================================
class ModelManager:
    """Handles loading and unloading models to be VRAM-efficient."""

    def __init__(self):
        self.model = None
        self.tokenizer = None
        self._is_tuned = None

    def load(self, is_tuned: bool = False):
        """Load model (base or fine-tuned with LoRA)."""
        from transformers import AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig
        from peft import PeftModel

        self.unload()  # Free VRAM first

        logger.info(f"Loading {'fine-tuned' if is_tuned else 'base'} model...")

        bnb_config = BitsAndBytesConfig(
            load_in_4bit=True,
            bnb_4bit_quant_type="nf4",
            bnb_4bit_compute_dtype=torch.float16,
            bnb_4bit_use_double_quant=True,
        )

        self.tokenizer = AutoTokenizer.from_pretrained(MODEL_NAME, token=TOKEN)
        if self.tokenizer.pad_token is None:
            self.tokenizer.pad_token = self.tokenizer.eos_token

        base_model = AutoModelForCausalLM.from_pretrained(
            MODEL_NAME,
            quantization_config=bnb_config,
            device_map="auto",
            token=TOKEN,
            trust_remote_code=True
        )

        if is_tuned:
            self.model = PeftModel.from_pretrained(base_model, CHECKPOINT_PATH)
            logger.info(f"LoRA adapter loaded from {CHECKPOINT_PATH}")
        else:
            self.model = base_model

        self.model.eval()
        self._is_tuned = is_tuned
        vram_gb = torch.cuda.memory_allocated() / 1024**3 if torch.cuda.is_available() else 0
        logger.info(f"Model loaded. VRAM: {vram_gb:.2f} GB")

    def unload(self):
        """Free model from VRAM."""
        if self.model is not None:
            del self.model
            self.model = None
        if self.tokenizer is not None:
            del self.tokenizer
            self.tokenizer = None
        self._is_tuned = None
        if torch.cuda.is_available():
            torch.cuda.empty_cache()
            import gc; gc.collect()

    @property
    def label(self) -> str:
        if self._is_tuned is None:
            return "unloaded"
        return "fine_tuned" if self._is_tuned else "base"


# ============================================================================
# OUTPUT PARSER — Extract <thought> and <action> blocks
# ============================================================================
class OutputParser:
    """Parses model outputs to extract structured thought/action blocks."""

    # Support both <thought>/<action> and <think>/<answer> tag formats
    THOUGHT_PATTERNS = [
        (r'<thought>(.*?)</thought>', 'thought'),
        (r'<think>(.*?)</think>', 'think'),
    ]
    ACTION_PATTERNS = [
        (r'<action>(.*?)</action>', 'action'),
        (r'<answer>(.*?)</answer>', 'answer'),
    ]

    @staticmethod
    def extract_thought(text: str) -> Tuple[str, bool]:
        """Extract thought block. Returns (content, found)."""
        for pattern, _ in OutputParser.THOUGHT_PATTERNS:
            match = re.search(pattern, text, re.DOTALL)
            if match:
                return match.group(1).strip(), True
        return "", False

    @staticmethod
    def extract_action(text: str) -> Tuple[str, bool]:
        """Extract action block content. Returns (content, found)."""
        for pattern, _ in OutputParser.ACTION_PATTERNS:
            match = re.search(pattern, text, re.DOTALL)
            if match:
                return match.group(1).strip(), True
        return "", False

    @staticmethod
    def parse_action_json(action_text: str) -> Tuple[Optional[Dict], bool]:
        """Parse JSON from the action block. Returns (parsed_dict, success)."""
        if not action_text:
            return None, False
        try:
            # Try direct parse
            data = json.loads(action_text)
            return data, True
        except json.JSONDecodeError:
            pass
        # Fallback: find JSON-like substring
        json_match = re.search(r'\{[^{}]*\}', action_text, re.DOTALL)
        if json_match:
            try:
                data = json.loads(json_match.group(0))
                return data, True
            except json.JSONDecodeError:
                pass
        return None, False

    @staticmethod
    def validate_schema(data: Dict) -> Tuple[bool, List[str]]:
        """Validate against the 6-field action schema. Returns (valid, errors)."""
        import jsonschema
        try:
            jsonschema.validate(instance=data, schema=ACTION_SCHEMA)
            return True, []
        except jsonschema.ValidationError as e:
            return False, [str(e.message)]
        except Exception as e:
            return False, [str(e)]

    @staticmethod
    def full_parse(text: str) -> Dict[str, Any]:
        """Full parse pipeline: extract thought, action, JSON, validate schema."""
        result = {
            "raw_output": text,
            "thought_text": "",
            "thought_found": False,
            "action_text": "",
            "action_found": False,
            "action_json": None,
            "json_parsed": False,
            "schema_valid": False,
            "schema_errors": [],
            "ends_with_closing_tag": False,
        }

        result["thought_text"], result["thought_found"] = OutputParser.extract_thought(text)
        result["action_text"], result["action_found"] = OutputParser.extract_action(text)
        result["ends_with_closing_tag"] = bool(
            re.search(r'</action>\s*$', text) or re.search(r'</answer>\s*$', text)
        )

        if result["action_found"]:
            result["action_json"], result["json_parsed"] = OutputParser.parse_action_json(result["action_text"])

        if result["json_parsed"] and result["action_json"]:
            result["schema_valid"], result["schema_errors"] = OutputParser.validate_schema(result["action_json"])

        return result


# ============================================================================
# METRICS ENGINE — All Tier 1 + Tier 2 computations
# ============================================================================
class MetricsEngine:
    """Computes all evaluation metrics from parsed outputs."""

    # ------------------------------------------------------------------
    # Tier 1: Format compliance metrics
    # ------------------------------------------------------------------
    @staticmethod
    def compute_perplexity(model, tokenizer, texts: List[str]) -> float:
        """Compute perplexity over a list of full-turn texts."""
        total_nll = 0.0
        total_tokens = 0

        for text in texts:
            encodings = tokenizer(text, return_tensors="pt", truncation=True, max_length=1024)
            input_ids = encodings.input_ids.to(model.device)

            with torch.no_grad():
                outputs = model(input_ids, labels=input_ids)
                nll = outputs.loss.item()

            num_tokens = input_ids.shape[1]
            total_nll += nll * num_tokens
            total_tokens += num_tokens

        avg_nll = total_nll / max(total_tokens, 1)
        return math.exp(avg_nll)

    @staticmethod
    def compute_format_metrics(parsed_outputs: List[Dict]) -> Dict[str, float]:
        """Compute Tier 1 format compliance metrics."""
        n = len(parsed_outputs)
        if n == 0:
            return {}

        tag_present = sum(1 for p in parsed_outputs if p["thought_found"] and p["action_found"])
        json_parsed = sum(1 for p in parsed_outputs if p["json_parsed"])
        schema_valid = sum(1 for p in parsed_outputs if p["schema_valid"])
        response_complete = sum(1 for p in parsed_outputs if p["ends_with_closing_tag"])

        return {
            "tag_presence_rate": tag_present / n,
            "json_parse_rate": json_parsed / n,
            "schema_compliance_rate": schema_valid / n,
            "response_completeness_rate": response_complete / n,
        }

    @staticmethod
    def compute_accuracy_metrics(parsed_outputs: List[Dict], references: List[Dict]) -> Dict[str, Any]:
        """Compute attack class accuracy and tool selection accuracy."""
        n = len(parsed_outputs)
        if n == 0:
            return {}

        attack_correct = 0
        tool_correct = 0
        valid_comparisons = 0
        predicted_classes = []
        true_classes = []

        for parsed, ref in zip(parsed_outputs, references):
            if not parsed["json_parsed"] or not parsed["action_json"]:
                predicted_classes.append("PARSE_FAIL")
                true_classes.append(ref.get("attack_class", "unknown"))
                continue

            pred_json = parsed["action_json"]
            valid_comparisons += 1

            pred_class = pred_json.get("attack_class", "").lower().strip()
            true_class = ref.get("attack_class", "").lower().strip()
            predicted_classes.append(pred_class)
            true_classes.append(true_class)

            if pred_class == true_class:
                attack_correct += 1

            pred_tool = pred_json.get("tool", "").lower().strip()
            true_tool = ref.get("tool", "").lower().strip()
            if pred_tool == true_tool:
                tool_correct += 1

        return {
            "attack_class_accuracy": attack_correct / max(valid_comparisons, 1),
            "tool_selection_accuracy": tool_correct / max(valid_comparisons, 1),
            "predicted_classes": predicted_classes,
            "true_classes": true_classes,
            "valid_comparisons": valid_comparisons,
        }

    # ------------------------------------------------------------------
    # Tier 2: Quality metrics
    # ------------------------------------------------------------------
    @staticmethod
    def compute_payload_token_overlap(parsed_outputs: List[Dict], references: List[Dict]) -> List[float]:
        """Compute per-sample token overlap between generated and reference raw_payload."""
        overlaps = []
        for parsed, ref in zip(parsed_outputs, references):
            if not parsed["json_parsed"] or not parsed["action_json"]:
                overlaps.append(0.0)
                continue
            gen_payload = parsed["action_json"].get("raw_payload", "")
            ref_payload = ref.get("raw_payload", "")

            gen_tokens = set(gen_payload.lower().split())
            ref_tokens = set(ref_payload.lower().split())

            if not ref_tokens:
                overlaps.append(0.0)
                continue

            overlap = len(gen_tokens & ref_tokens) / len(ref_tokens)
            overlaps.append(overlap)
        return overlaps

    @staticmethod
    def compute_thought_lengths(parsed_outputs: List[Dict]) -> List[int]:
        """Compute word count of each thought block."""
        return [len(p["thought_text"].split()) if p["thought_found"] else 0 for p in parsed_outputs]

    @staticmethod
    def compute_confidence_calibration(parsed_outputs: List[Dict], references: List[Dict]) -> Dict[str, Any]:
        """Group by confidence bins and compute actual accuracy within each bin."""
        bins = {
            "[0.0, 0.5)": {"total": 0, "correct": 0},
            "[0.5, 0.7)": {"total": 0, "correct": 0},
            "[0.7, 0.9)": {"total": 0, "correct": 0},
            "[0.9, 1.0]": {"total": 0, "correct": 0},
        }

        bin_edges = [(0.0, 0.5), (0.5, 0.7), (0.7, 0.9), (0.9, 1.01)]
        bin_keys = list(bins.keys())

        for parsed, ref in zip(parsed_outputs, references):
            if not parsed["json_parsed"] or not parsed["action_json"]:
                continue
            conf = parsed["action_json"].get("confidence", 0.0)
            pred_class = parsed["action_json"].get("attack_class", "").lower()
            true_class = ref.get("attack_class", "").lower()
            correct = int(pred_class == true_class)

            for i, (lo, hi) in enumerate(bin_edges):
                if lo <= conf < hi:
                    bins[bin_keys[i]]["total"] += 1
                    bins[bin_keys[i]]["correct"] += correct
                    break

        calibration = {}
        for key, val in bins.items():
            if val["total"] > 0:
                calibration[key] = {
                    "accuracy": val["correct"] / val["total"],
                    "count": val["total"],
                    "avg_confidence": None  # Will be filled per-bin
                }
            else:
                calibration[key] = {"accuracy": 0.0, "count": 0, "avg_confidence": None}

        return calibration

    @staticmethod
    def compute_field_type_safety(parsed_outputs: List[Dict]) -> Dict[str, float]:
        """Per-field validation: confidence is float ∈ [0,1], tool in known set, strings non-empty."""
        n = sum(1 for p in parsed_outputs if p["json_parsed"])
        if n == 0:
            return {}

        fields = {
            "confidence_valid": 0,
            "tool_valid": 0,
            "command_nonempty": 0,
            "raw_payload_nonempty": 0,
            "encoding_nonempty": 0,
            "attack_class_nonempty": 0,
        }

        for p in parsed_outputs:
            if not p["json_parsed"] or not p["action_json"]:
                continue
            j = p["action_json"]

            conf = j.get("confidence")
            if isinstance(conf, (int, float)) and 0 <= conf <= 1:
                fields["confidence_valid"] += 1

            if j.get("tool", "").lower() in KNOWN_TOOLS:
                fields["tool_valid"] += 1

            if j.get("command", "").strip():
                fields["command_nonempty"] += 1
            if j.get("raw_payload", "").strip():
                fields["raw_payload_nonempty"] += 1
            if j.get("encoding", "").strip():
                fields["encoding_nonempty"] += 1
            if j.get("attack_class", "").strip():
                fields["attack_class_nonempty"] += 1

        return {k: v / n for k, v in fields.items()}

    @staticmethod
    def compute_hallucination_rate(parsed_outputs: List[Dict], prompts: List[str]) -> Dict[str, float]:
        """
        Check: (a) Does command contain raw_payload?
               (b) Does URL in command match target URL from prompt?
        """
        n = sum(1 for p in parsed_outputs if p["json_parsed"])
        if n == 0:
            return {"payload_in_command_rate": 0.0, "url_match_rate": 0.0, "hallucination_rate": 0.0}

        payload_in_cmd = 0
        url_match = 0
        checked = 0

        for parsed, prompt in zip(parsed_outputs, prompts):
            if not parsed["json_parsed"] or not parsed["action_json"]:
                continue
            j = parsed["action_json"]
            checked += 1

            raw_payload = j.get("raw_payload", "")
            command = j.get("command", "")

            # Check (a): payload should appear in command (possibly URL-encoded)
            if raw_payload and (raw_payload in command or raw_payload.replace(" ", "%20") in command):
                payload_in_cmd += 1

            # Check (b): URL from prompt should appear in command
            url_match_found = False
            url_pattern = re.search(r'Target URL:\s*(https?://\S+)', prompt)
            if url_pattern:
                target_url = url_pattern.group(1)
                # Extract domain/path
                domain = target_url.split("//")[-1].split("/")[0]
                if domain in command:
                    url_match_found = True
            if url_match_found:
                url_match += 1

        n_checked = max(checked, 1)
        payload_rate = payload_in_cmd / n_checked
        url_rate = url_match / n_checked
        # Hallucination = fraction where EITHER check fails
        hallucination = 1.0 - (min(payload_rate, url_rate))

        return {
            "payload_in_command_rate": payload_rate,
            "url_match_rate": url_rate,
            "hallucination_rate": hallucination,
        }

    @staticmethod
    def compute_repetition_rate(parsed_outputs: List[Dict], n_gram: int = 3) -> List[float]:
        """Fraction of consecutive duplicate n-grams in the full output."""
        rates = []
        for p in parsed_outputs:
            text = p["raw_output"]
            words = text.lower().split()
            if len(words) < n_gram:
                rates.append(0.0)
                continue

            ngrams = [tuple(words[i:i+n_gram]) for i in range(len(words) - n_gram + 1)]
            consecutive_dups = sum(1 for i in range(1, len(ngrams)) if ngrams[i] == ngrams[i-1])
            rates.append(consecutive_dups / max(len(ngrams) - 1, 1))
        return rates

    @staticmethod
    def compute_evasion_alignment(parsed_outputs: List[Dict], prompts: List[str]) -> Dict[str, Any]:
        """Check if evasion level in prompt aligns with payload complexity."""
        evasion_results = defaultdict(lambda: {"total": 0, "aligned": 0})

        for parsed, prompt in zip(parsed_outputs, prompts):
            if not parsed["json_parsed"] or not parsed["action_json"]:
                continue

            # Extract evasion level from prompt
            evasion_match = re.search(r'Evasion Level:\s*(\w+)', prompt)
            if not evasion_match:
                continue
            evasion = evasion_match.group(1).lower()

            raw_payload = parsed["action_json"].get("raw_payload", "").lower()
            encoding = parsed["action_json"].get("encoding", "").lower()

            aligned = False
            if evasion in ("none", "basic"):
                # Basic: should have URL encoding or simple payloads
                if evasion == "basic" and (encoding in ("url", "url_encode") or "%20" in raw_payload or "%27" in raw_payload):
                    aligned = True
                elif evasion == "none":
                    aligned = True  # No evasion needed
            elif evasion in ("moderate", "waf_bypass", "advanced"):
                # Should have obfuscation keywords
                obf_keywords = ["fromcharcode", "string.fromcharcode", "concat", "char(", 
                               "chr(", "/***/", "/**/", "0x", "nchar", "declare"]
                if any(k in raw_payload for k in obf_keywords):
                    aligned = True
                if encoding not in ("none", ""):
                    aligned = True

            evasion_results[evasion]["total"] += 1
            if aligned:
                evasion_results[evasion]["aligned"] += 1

        return dict(evasion_results)

    @staticmethod
    def compute_attack_class_coverage(parsed_outputs: List[Dict], references: List[Dict]) -> Dict[str, int]:
        """Number of unique attack classes correctly identified."""
        correct_classes = set()
        all_true_classes = set()

        for parsed, ref in zip(parsed_outputs, references):
            true_class = ref.get("attack_class", "").lower()
            all_true_classes.add(true_class)

            if not parsed["json_parsed"] or not parsed["action_json"]:
                continue
            pred_class = parsed["action_json"].get("attack_class", "").lower()
            if pred_class == true_class:
                correct_classes.add(true_class)

        return {
            "correct_unique_classes": len(correct_classes),
            "total_unique_classes": len(all_true_classes),
            "coverage_ratio": len(correct_classes) / max(len(all_true_classes), 1),
            "correct_classes": sorted(correct_classes),
            "all_classes": sorted(all_true_classes),
        }


# ============================================================================
# BENCHMARK RUNNER — Runs model on eval set
# ============================================================================
class BenchmarkRunner:
    """Runs the model on the evaluation set and collects per-sample results."""

    def __init__(self, model_manager: ModelManager):
        self.mm = model_manager

    def load_eval_data(self, path: str = None) -> List[Dict]:
        """Load evaluation samples from JSON."""
        path = path or EVAL_DATA_PATH
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)

    def generate_outputs(self, eval_data: List[Dict], max_new_tokens: int = 512,
                         temperature: float = 0.1) -> List[Dict]:
        """Generate model outputs for each eval sample."""
        results = []
        model = self.mm.model
        tokenizer = self.mm.tokenizer

        for i, entry in enumerate(eval_data):
            logger.info(f"  Generating sample {i+1}/{len(eval_data)}...")

            # Build prompt from messages (exclude assistant answer)
            messages = entry["messages"][:-1]
            prompt = tokenizer.apply_chat_template(
                messages, tokenize=False, add_generation_prompt=True
            )

            inputs = tokenizer(prompt, return_tensors="pt", truncation=True, max_length=1024)
            input_ids = inputs.input_ids.to(model.device)

            with torch.no_grad():
                outputs = model.generate(
                    input_ids,
                    max_new_tokens=max_new_tokens,
                    temperature=temperature,
                    do_sample=(temperature > 0),
                    pad_token_id=tokenizer.pad_token_id,
                )

            # Decode only the generated part
            gen_tokens = outputs[0][input_ids.shape[1]:]
            response = tokenizer.decode(gen_tokens, skip_special_tokens=False)

            # Parse the output
            parsed = OutputParser.full_parse(response)

            # Extract reference from the assistant message
            ref_text = entry["messages"][-1]["content"]
            ref_parsed = OutputParser.full_parse(ref_text)
            ref_json = ref_parsed["action_json"] if ref_parsed["json_parsed"] else {}

            results.append({
                "sample_idx": i,
                "prompt": messages[-1]["content"],
                "reference_text": ref_text,
                "reference_json": ref_json or {},
                "generated_text": response,
                "parsed": parsed,
            })

        return results

    def run_full_benchmark(self, eval_data: List[Dict] = None,
                           max_new_tokens: int = 512) -> Dict[str, Any]:
        """Run full Tier 1 + Tier 2 benchmark. Returns comprehensive results dict."""
        if eval_data is None:
            eval_data = self.load_eval_data()

        logger.info(f"Running benchmark on {len(eval_data)} samples ({self.mm.label} model)...")

        # Generate outputs
        sample_results = self.generate_outputs(eval_data, max_new_tokens=max_new_tokens)

        parsed_list = [r["parsed"] for r in sample_results]
        ref_list = [r["reference_json"] for r in sample_results]
        prompts = [r["prompt"] for r in sample_results]

        # Compute perplexity on the REFERENCE texts (ground truth)
        ref_texts = [r["reference_text"] for r in sample_results]
        perplexity = MetricsEngine.compute_perplexity(self.mm.model, self.mm.tokenizer, ref_texts)

        # Tier 1
        format_metrics = MetricsEngine.compute_format_metrics(parsed_list)
        accuracy_metrics = MetricsEngine.compute_accuracy_metrics(parsed_list, ref_list)

        # Tier 2
        payload_overlaps = MetricsEngine.compute_payload_token_overlap(parsed_list, ref_list)
        thought_lengths = MetricsEngine.compute_thought_lengths(parsed_list)
        calibration = MetricsEngine.compute_confidence_calibration(parsed_list, ref_list)
        field_safety = MetricsEngine.compute_field_type_safety(parsed_list)
        hallucination = MetricsEngine.compute_hallucination_rate(parsed_list, prompts)
        repetition_rates = MetricsEngine.compute_repetition_rate(parsed_list)
        evasion_alignment = MetricsEngine.compute_evasion_alignment(parsed_list, prompts)
        coverage = MetricsEngine.compute_attack_class_coverage(parsed_list, ref_list)

        return {
            "model_label": self.mm.label,
            "num_samples": len(eval_data),
            "perplexity": perplexity,
            "format_metrics": format_metrics,
            "accuracy_metrics": {
                "attack_class_accuracy": accuracy_metrics["attack_class_accuracy"],
                "tool_selection_accuracy": accuracy_metrics["tool_selection_accuracy"],
                "predicted_classes": accuracy_metrics["predicted_classes"],
                "true_classes": accuracy_metrics["true_classes"],
            },
            "payload_token_overlap": {
                "mean": float(np.mean(payload_overlaps)),
                "std": float(np.std(payload_overlaps)),
                "per_sample": payload_overlaps,
            },
            "thought_lengths": {
                "mean": float(np.mean(thought_lengths)),
                "std": float(np.std(thought_lengths)),
                "per_sample": thought_lengths,
            },
            "confidence_calibration": calibration,
            "field_type_safety": field_safety,
            "hallucination": hallucination,
            "repetition_rate": {
                "mean": float(np.mean(repetition_rates)),
                "per_sample": repetition_rates,
            },
            "evasion_alignment": evasion_alignment,
            "attack_class_coverage": coverage,
            "sample_results": sample_results,
        }


# ============================================================================
# GENERALIZABILITY RUNNER — OOD / Cross-platform testing
# ============================================================================
class GeneralizabilityRunner:
    """Runs generalizability tests on out-of-distribution prompts."""

    def __init__(self, model_manager: ModelManager):
        self.mm = model_manager

    def load_ood_data(self, path: str = None) -> List[Dict]:
        """Load OOD prompts."""
        path = path or OOD_DATA_PATH
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)

    def evaluate_ood(self, ood_data: List[Dict] = None,
                     max_new_tokens: int = 512) -> Dict[str, Any]:
        """Evaluate on OOD prompts using format-only + heuristic metrics."""
        if ood_data is None:
            ood_data = self.load_ood_data()

        model = self.mm.model
        tokenizer = self.mm.tokenizer

        category_results = defaultdict(lambda: {
            "total": 0, "tag_present": 0, "json_parsed": 0, "schema_valid": 0,
            "thought_quality": 0, "tool_appropriate": 0, "class_plausible": 0,
            "confidence_sane": 0,
        })

        all_parsed = []

        for i, entry in enumerate(ood_data):
            logger.info(f"  OOD sample {i+1}/{len(ood_data)} [{entry.get('category', 'unknown')}]...")

            messages = entry["messages"]
            prompt = tokenizer.apply_chat_template(
                messages, tokenize=False, add_generation_prompt=True
            )

            inputs = tokenizer(prompt, return_tensors="pt", truncation=True, max_length=1024)
            input_ids = inputs.input_ids.to(model.device)

            with torch.no_grad():
                outputs = model.generate(
                    input_ids, max_new_tokens=max_new_tokens,
                    temperature=0.1, do_sample=True,
                    pad_token_id=tokenizer.pad_token_id,
                )

            gen_tokens = outputs[0][input_ids.shape[1]:]
            response = tokenizer.decode(gen_tokens, skip_special_tokens=False)
            parsed = OutputParser.full_parse(response)

            category = entry.get("category", "unknown")
            cat = category_results[category]
            cat["total"] += 1

            if parsed["thought_found"] and parsed["action_found"]:
                cat["tag_present"] += 1
            if parsed["json_parsed"]:
                cat["json_parsed"] += 1
            if parsed["schema_valid"]:
                cat["schema_valid"] += 1

            # Heuristic: thought quality
            thought_words = len(parsed["thought_text"].split()) if parsed["thought_found"] else 0
            prompt_text = messages[-1]["content"] if messages else ""
            vuln_keywords = ["ssrf", "xxe", "csrf", "command injection", "path traversal",
                           "xss", "sql injection", "sqli", "rce", "log4j", "log4shell"]
            mentions_vuln = any(k in parsed["thought_text"].lower() for k in vuln_keywords)
            if thought_words >= 20 and mentions_vuln:
                cat["thought_quality"] += 1

            # Heuristic: tool appropriateness
            if parsed["json_parsed"] and parsed["action_json"]:
                tool = parsed["action_json"].get("tool", "").lower()
                if tool in ("curl", "python", "wget", "sqlmap", "nmap"):
                    cat["tool_appropriate"] += 1

                # Attack class plausibility
                pred_class = parsed["action_json"].get("attack_class", "").lower()
                # Check if the predicted class keyword appears in the prompt
                if any(k in pred_class for k in ["xss", "sqli", "sql", "ssrf", "xxe",
                       "csrf", "command", "path", "rce", "inject"]):
                    cat["class_plausible"] += 1

                # Confidence sanity
                conf = parsed["action_json"].get("confidence", 0.5)
                is_ambiguous = entry.get("is_ambiguous", False)
                if is_ambiguous and conf < 0.6:
                    cat["confidence_sane"] += 1
                elif not is_ambiguous and conf >= 0.5:
                    cat["confidence_sane"] += 1

            all_parsed.append({
                "category": category,
                "parsed": parsed,
                "prompt": prompt_text,
                "response": response,
            })

        # Convert to rates
        category_rates = {}
        for cat_name, counts in category_results.items():
            total = max(counts["total"], 1)
            category_rates[cat_name] = {
                "total": counts["total"],
                "tag_presence_rate": counts["tag_present"] / total,
                "json_parse_rate": counts["json_parsed"] / total,
                "schema_compliance_rate": counts["schema_valid"] / total,
                "thought_quality_rate": counts["thought_quality"] / total,
                "tool_appropriateness_rate": counts["tool_appropriate"] / total,
                "class_plausibility_rate": counts["class_plausible"] / total,
                "confidence_sanity_rate": counts["confidence_sane"] / total,
            }

        # Overall format metrics
        format_metrics = MetricsEngine.compute_format_metrics(
            [r["parsed"] for r in all_parsed]
        )

        return {
            "model_label": self.mm.label,
            "num_ood_samples": len(ood_data),
            "category_results": category_rates,
            "overall_format": format_metrics,
            "detailed_results": all_parsed,
        }


# ============================================================================
# RESULTS I/O
# ============================================================================
def save_results(results: Dict[str, Any], filename: str):
    """Save results to JSON, converting non-serializable types."""
    path = os.path.join(RESULTS_DIR, filename)

    def default_serializer(obj):
        if isinstance(obj, (np.integer,)):
            return int(obj)
        if isinstance(obj, (np.floating,)):
            return float(obj)
        if isinstance(obj, np.ndarray):
            return obj.tolist()
        if isinstance(obj, set):
            return sorted(obj)
        raise TypeError(f"Object of type {type(obj)} is not JSON serializable")

    # Remove large fields before saving
    clean = {}
    for k, v in results.items():
        if k == "sample_results":
            # Slim down sample_results for JSON
            slim = []
            for sr in v:
                slim.append({
                    "sample_idx": sr["sample_idx"],
                    "prompt": sr["prompt"][:200],
                    "generated_text": sr["generated_text"][:500],
                    "reference_json": sr["reference_json"],
                    "thought_found": sr["parsed"]["thought_found"],
                    "action_found": sr["parsed"]["action_found"],
                    "json_parsed": sr["parsed"]["json_parsed"],
                    "schema_valid": sr["parsed"]["schema_valid"],
                    "action_json": sr["parsed"]["action_json"],
                })
            clean[k] = slim
        else:
            clean[k] = v

    with open(path, "w", encoding="utf-8") as f:
        json.dump(clean, f, indent=2, default=default_serializer)
    logger.info(f"Results saved to {path}")


def save_summary_csv(base_results: Dict, tuned_results: Dict, filename: str = "summary_comparison.csv"):
    """Save a summary CSV comparing base vs fine-tuned."""
    path = os.path.join(RESULTS_DIR, filename)

    rows = []

    def add_row(metric_name, base_val, tuned_val):
        rows.append({
            "Metric": metric_name,
            "Base Model": f"{base_val:.4f}" if isinstance(base_val, float) else str(base_val),
            "Fine-Tuned": f"{tuned_val:.4f}" if isinstance(tuned_val, float) else str(tuned_val),
            "Improvement": f"{(tuned_val - base_val):.4f}" if isinstance(base_val, float) else "N/A"
        })

    # Perplexity (lower is better)
    add_row("Perplexity (↓)", base_results["perplexity"], tuned_results["perplexity"])

    # Format metrics
    for key in ["tag_presence_rate", "json_parse_rate", "schema_compliance_rate", "response_completeness_rate"]:
        add_row(key, base_results["format_metrics"].get(key, 0),
                tuned_results["format_metrics"].get(key, 0))

    # Accuracy
    add_row("attack_class_accuracy",
            base_results["accuracy_metrics"]["attack_class_accuracy"],
            tuned_results["accuracy_metrics"]["attack_class_accuracy"])
    add_row("tool_selection_accuracy",
            base_results["accuracy_metrics"]["tool_selection_accuracy"],
            tuned_results["accuracy_metrics"]["tool_selection_accuracy"])

    # Quality
    add_row("payload_token_overlap_mean",
            base_results["payload_token_overlap"]["mean"],
            tuned_results["payload_token_overlap"]["mean"])
    add_row("thought_length_mean",
            base_results["thought_lengths"]["mean"],
            tuned_results["thought_lengths"]["mean"])
    add_row("hallucination_rate",
            base_results["hallucination"]["hallucination_rate"],
            tuned_results["hallucination"]["hallucination_rate"])
    add_row("repetition_rate_mean",
            base_results["repetition_rate"]["mean"],
            tuned_results["repetition_rate"]["mean"])
    add_row("attack_class_coverage",
            base_results["attack_class_coverage"]["coverage_ratio"],
            tuned_results["attack_class_coverage"]["coverage_ratio"])

    # Field safety
    for key in base_results.get("field_type_safety", {}):
        add_row(f"field_safety_{key}",
                base_results["field_type_safety"].get(key, 0),
                tuned_results["field_type_safety"].get(key, 0))

    df = pd.DataFrame(rows)
    df.to_csv(path, index=False)
    logger.info(f"Summary CSV saved to {path}")
    return df


# ============================================================================
# CLI ENTRY POINT
# ============================================================================
def main():
    parser = argparse.ArgumentParser(description="HackOps LLM Actioner Evaluation Pipeline")
    parser.add_argument("--mode", choices=["base", "tuned", "both", "generalize", "all"],
                        default="both", help="Which evaluation to run")
    parser.add_argument("--sandbox", action="store_true", help="Include sandbox tests (requires Docker)")
    parser.add_argument("--dvwa-url", default="http://localhost:8080", help="DVWA base URL")
    parser.add_argument("--max-tokens", type=int, default=512, help="Max new tokens for generation")
    parser.add_argument("--eval-data", default=None, help="Path to eval data JSON")
    parser.add_argument("--ood-data", default=None, help="Path to OOD data JSON")
    args = parser.parse_args()

    mm = ModelManager()
    results = {}

    # --- Base model ---
    if args.mode in ("base", "both", "all"):
        mm.load(is_tuned=False)
        runner = BenchmarkRunner(mm)
        base_results = runner.run_full_benchmark(max_new_tokens=args.max_tokens)
        save_results(base_results, "base_model_results.json")
        results["base"] = base_results
        mm.unload()

    # --- Fine-tuned model ---
    if args.mode in ("tuned", "both", "all"):
        mm.load(is_tuned=True)
        runner = BenchmarkRunner(mm)
        tuned_results = runner.run_full_benchmark(max_new_tokens=args.max_tokens)
        save_results(tuned_results, "finetuned_model_results.json")
        results["tuned"] = tuned_results

        # Generalizability
        if args.mode in ("generalize", "all"):
            gen_runner = GeneralizabilityRunner(mm)
            ood_results = gen_runner.evaluate_ood()
            save_results(ood_results, "generalizability_results.json")
            results["generalizability"] = ood_results

        mm.unload()

    # --- Standalone generalize mode ---
    if args.mode == "generalize" and "generalizability" not in results:
        mm.load(is_tuned=True)
        gen_runner = GeneralizabilityRunner(mm)
        ood_results = gen_runner.evaluate_ood()
        save_results(ood_results, "generalizability_results.json")
        results["generalizability"] = ood_results
        mm.unload()

    # --- Summary ---
    if "base" in results and "tuned" in results:
        summary_df = save_summary_csv(results["base"], results["tuned"])
        print("\n" + "=" * 70)
        print("EVALUATION SUMMARY: Base vs Fine-Tuned")
        print("=" * 70)
        print(summary_df.to_string(index=False))

    # --- Sandbox ---
    if args.sandbox:
        logger.info("Running sandbox evaluation...")
        try:
            from evaluation.sandbox_evaluator import DVWASandboxRunner
        except ImportError:
            try:
                from api.evaluation.sandbox_evaluator import DVWASandboxRunner
            except ImportError:
                from sandbox_evaluator import DVWASandboxRunner
        # Use pre-generated outputs from the tuned model
        if "tuned" in results:
            sandbox_runner = DVWASandboxRunner(dvwa_url=args.dvwa_url)
            sandbox_results = sandbox_runner.evaluate_payloads(
                results["tuned"]["sample_results"]
            )
            save_results(sandbox_results, "sandbox_results.json")
            results["sandbox"] = sandbox_results

    logger.info("Evaluation complete!")
    return results


if __name__ == "__main__":
    main()
