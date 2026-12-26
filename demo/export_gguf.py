"""
HackOps — Export Fine-tuned LoRA to GGUF Format
=================================================
This script merges your LoRA adapters with the base Qwen model and converts
the result to a GGUF file that can run on CPU (no GPU required).

Usage:
    cd d:\graduation_project\HackOps\api
    python ../demo/export_gguf.py

Requirements (install in your api venv):
    pip install transformers peft torch
    pip install llama-cpp-python   (for the conversion step)

The output file (red_actioner.gguf) should be uploaded to your HF Space.
"""

import os
import sys
import shutil

# Paths — adjust if your structure differs
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.dirname(SCRIPT_DIR)
API_DIR = os.path.join(PROJECT_ROOT, "api")

LORA_PATH = os.path.join(API_DIR, "checkpoints", "red_actioner_7b", "final_lora")
MERGED_OUTPUT = os.path.join(API_DIR, "merged_model")
GGUF_OUTPUT = os.path.join(PROJECT_ROOT, "demo", "red_actioner.gguf")

BASE_MODEL_NAME = "Qwen/Qwen2.5-7B-Instruct"


def step1_merge_lora():
    """Merge LoRA adapters into the base model weights."""
    print("=" * 60)
    print("STEP 1: Merging LoRA adapters with base model")
    print("=" * 60)
    
    if not os.path.exists(LORA_PATH):
        print(f"ERROR: LoRA checkpoint not found at: {LORA_PATH}")
        print("Make sure you have trained the model first (see LLM_Actioner_FineTuning.ipynb)")
        sys.exit(1)
    
    print(f"  Base model:  {BASE_MODEL_NAME}")
    print(f"  LoRA path:   {LORA_PATH}")
    print(f"  Output path: {MERGED_OUTPUT}")
    print()
    
    from transformers import AutoModelForCausalLM, AutoTokenizer
    from peft import PeftModel
    
    print("  [1/4] Loading tokenizer...")
    tokenizer = AutoTokenizer.from_pretrained(BASE_MODEL_NAME, trust_remote_code=True)
    
    print("  [2/4] Loading base model (this may take a few minutes)...")
    base_model = AutoModelForCausalLM.from_pretrained(
        BASE_MODEL_NAME,
        torch_dtype="auto",
        device_map="cpu",  # CPU to avoid VRAM issues during merge
        trust_remote_code=True
    )
    
    print("  [3/4] Loading and merging LoRA adapters...")
    model = PeftModel.from_pretrained(base_model, LORA_PATH)
    merged_model = model.merge_and_unload()
    
    print("  [4/4] Saving merged model...")
    os.makedirs(MERGED_OUTPUT, exist_ok=True)
    merged_model.save_pretrained(MERGED_OUTPUT)
    tokenizer.save_pretrained(MERGED_OUTPUT)
    
    print(f"\n  ✅ Merged model saved to: {MERGED_OUTPUT}")
    return True


def step2_convert_to_gguf():
    """Convert the merged model to GGUF format using llama.cpp."""
    print()
    print("=" * 60)
    print("STEP 2: Converting to GGUF (Q4_K_M quantization)")
    print("=" * 60)
    
    if not os.path.exists(MERGED_OUTPUT):
        print(f"ERROR: Merged model not found at: {MERGED_OUTPUT}")
        print("Run step 1 first.")
        sys.exit(1)
    
    print(f"  Input:  {MERGED_OUTPUT}")
    print(f"  Output: {GGUF_OUTPUT}")
    print()
    
    # Try using the llama-cpp-python conversion
    try:
        import subprocess
        
        # Method 1: Try llama.cpp's convert script if available
        # First, check if we have the convert script from llama-cpp-python
        convert_cmd = [
            sys.executable, "-m", "llama_cpp.convert",
            "--outfile", GGUF_OUTPUT,
            "--outtype", "q4_k_m",
            MERGED_OUTPUT
        ]
        
        print(f"  Running: {' '.join(convert_cmd)}")
        result = subprocess.run(convert_cmd, capture_output=True, text=True)
        
        if result.returncode == 0:
            print(f"\n  ✅ GGUF file created: {GGUF_OUTPUT}")
            file_size = os.path.getsize(GGUF_OUTPUT) / (1024 ** 3)
            print(f"  📦 File size: {file_size:.2f} GB")
            return True
        else:
            print(f"  ⚠️  llama_cpp.convert failed: {result.stderr[:500]}")
            raise RuntimeError("llama_cpp.convert failed")
            
    except Exception as e:
        print(f"\n  ⚠️  Automatic conversion failed: {e}")
        print()
        print("  " + "=" * 56)
        print("  MANUAL CONVERSION INSTRUCTIONS")
        print("  " + "=" * 56)
        print()
        print("  Option A — Use llama.cpp (recommended):")
        print("    1. git clone https://github.com/ggerganov/llama.cpp")
        print("    2. cd llama.cpp && pip install -r requirements.txt")
        print(f"    3. python convert_hf_to_gguf.py {MERGED_OUTPUT} --outtype q4_k_m --outfile {GGUF_OUTPUT}")
        print()
        print("  Option B — Use HuggingFace AutoGGUF (web-based):")
        print("    1. Upload your merged model to a HuggingFace repo")
        print("    2. Go to https://huggingface.co/spaces/ggml-org/gguf-my-repo")
        print("    3. Select your repo and Q4_K_M quantization")
        print("    4. Download the resulting .gguf file")
        print()
        print(f"  Then place the .gguf file at: {GGUF_OUTPUT}")
        return False


def main():
    print()
    print("╔══════════════════════════════════════════════════════════╗")
    print("║   HackOps — LoRA to GGUF Export Pipeline                ║")
    print("║   Converts your fine-tuned model for free CPU hosting   ║")
    print("╚══════════════════════════════════════════════════════════╝")
    print()
    
    # Check if merged model already exists
    if os.path.exists(MERGED_OUTPUT) and os.listdir(MERGED_OUTPUT):
        print(f"ℹ️  Merged model already exists at {MERGED_OUTPUT}")
        response = input("   Skip Step 1 (merge)? [Y/n]: ").strip().lower()
        if response != 'n':
            print("   Skipping merge step...")
        else:
            step1_merge_lora()
    else:
        step1_merge_lora()
    
    # Check if GGUF already exists
    if os.path.exists(GGUF_OUTPUT):
        file_size = os.path.getsize(GGUF_OUTPUT) / (1024 ** 3)
        print(f"\nℹ️  GGUF file already exists ({file_size:.2f} GB): {GGUF_OUTPUT}")
        response = input("   Overwrite? [y/N]: ").strip().lower()
        if response != 'y':
            print("   Done! Your GGUF is ready.")
            return
    
    success = step2_convert_to_gguf()
    
    print()
    print("=" * 60)
    if success:
        print("🎉 EXPORT COMPLETE!")
        print(f"   GGUF file: {GGUF_OUTPUT}")
        print()
        print("   Next steps:")
        print("   1. Upload this file to your Hugging Face Space")
        print("   2. Place it at /app/model.gguf inside the container")
        print("   3. The demo will automatically switch to LIVE mode")
    else:
        print("⚠️  GGUF conversion requires manual steps (see instructions above)")
        print(f"   Merged model is ready at: {MERGED_OUTPUT}")
    print("=" * 60)


if __name__ == "__main__":
    main()
