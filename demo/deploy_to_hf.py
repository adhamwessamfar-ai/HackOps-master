"""
HackOps Demo — One-Click Deployment to Hugging Face Spaces
===========================================================
This script automates the entire deployment process:
  1. Installs huggingface_hub if needed
  2. Logs you in to Hugging Face
  3. Creates a new Space (Docker SDK)
  4. Uploads all necessary files in the correct structure
  5. Triggers the build

Usage:
  python demo/deploy_to_hf.py

Requirements:
  - Python 3.8+
  - Internet connection
  - A free Hugging Face account (https://huggingface.co/join)
"""

import os
import sys
import subprocess
import shutil
import io
from pathlib import Path

# Fix Windows console encoding
if sys.platform == "win32":
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")
    sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding="utf-8", errors="replace")

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
PROJECT_ROOT = Path(__file__).resolve().parent.parent  # d:\graduation_project\HackOps
DEMO_DIR = PROJECT_ROOT / "demo"
SPACE_NAME = "HackOps-Demo"

# Files to upload (source_path_relative_to_project_root -> destination_in_space)
FILES_TO_UPLOAD = {
    # Demo infrastructure (must be at specific paths)
    "demo/Dockerfile": "Dockerfile",           # HF expects Dockerfile at root
    "demo/README.md": "README.md",             # HF reads metadata from root README
    "demo/app.py": "demo/app.py",
    "demo/requirements.txt": "demo/requirements.txt",
    "demo/supervisord.conf": "demo/supervisord.conf",
    "demo/entrypoint.sh": "demo/entrypoint.sh",
    
    # Application scripts
    "generate_vulns.py": "generate_vulns.py",
    "apply_vulns.php": "apply_vulns.php",
    "requirements_docker.txt": "requirements_docker.txt",
    
    # API data (eval examples for demo mode)
    "api/data/red_actioner_sft_eval.json": "api/data/red_actioner_sft_eval.json",
    "api/data/red_actioner_sft_train.json": "api/data/red_actioner_sft_train.json",
    
    # DVWA pages registry
    "api/dvwa_pages.py": "api/dvwa_pages.py",
}

# Directories to upload entirely
DIRS_TO_UPLOAD = {
    "dvwa": "dvwa",           # The entire DVWA target app
    "templates": "templates", # PHP templates for vulnerability generation
}


def install_hf_hub():
    """Install huggingface_hub if not present."""
    try:
        import huggingface_hub
        print(f"[✓] huggingface_hub v{huggingface_hub.__version__} already installed")
    except ImportError:
        print("[*] Installing huggingface_hub...")
        subprocess.check_call([sys.executable, "-m", "pip", "install", "huggingface_hub[cli]"])
        print("[✓] huggingface_hub installed")


def login_to_hf():
    """Ensure user is logged in to Hugging Face."""
    from huggingface_hub import HfApi
    api = HfApi()
    
    try:
        user_info = api.whoami()
        username = user_info["name"]
        print(f"[✓] Logged in as: {username}")
        return username, api
    except Exception:
        print("\n" + "=" * 60)
        print("  You need to log in to Hugging Face")
        print("=" * 60)
        print("\nOption 1: Run this command first:")
        print("  huggingface-cli login")
        print("\nOption 2: Set the HF_TOKEN environment variable:")
        print("  set HF_TOKEN=hf_your_token_here")
        print("\nGet your token at: https://huggingface.co/settings/tokens")
        print("  (Select 'Write' permission)\n")
        
        # Try interactive login
        token = input("Paste your HF token here (or press Enter to abort): ").strip()
        if not token:
            print("[!] Aborted. Please log in first.")
            sys.exit(1)
        
        from huggingface_hub import login
        login(token=token)
        
        user_info = api.whoami()
        username = user_info["name"]
        print(f"[✓] Logged in as: {username}")
        return username, api


def create_space(username, api):
    """Create the HF Space if it doesn't exist."""
    repo_id = f"{username}/{SPACE_NAME}"
    
    try:
        api.repo_info(repo_id=repo_id, repo_type="space")
        print(f"[✓] Space '{repo_id}' already exists")
    except Exception:
        print(f"[*] Creating Space: {repo_id}")
        api.create_repo(
            repo_id=SPACE_NAME,
            repo_type="space",
            space_sdk="docker",
            private=False,
        )
        print(f"[✓] Space created: https://huggingface.co/spaces/{repo_id}")
    
    return repo_id


def upload_files(repo_id, api):
    """Upload all project files to the Space."""
    from huggingface_hub import CommitOperationAdd
    
    operations = []
    
    # Upload individual files
    print(f"\n[*] Preparing files for upload...")
    for src_rel, dst_path in FILES_TO_UPLOAD.items():
        src_abs = PROJECT_ROOT / src_rel
        if src_abs.exists():
            print(f"  + {src_rel} -> {dst_path}")
            operations.append(
                CommitOperationAdd(
                    path_in_repo=dst_path,
                    path_or_fileobj=str(src_abs),
                )
            )
        else:
            print(f"  ! MISSING: {src_rel} (skipped)")
    
    # Upload directories
    for src_dir_rel, dst_dir in DIRS_TO_UPLOAD.items():
        src_dir = PROJECT_ROOT / src_dir_rel
        if src_dir.is_dir():
            file_count = 0
            for file_path in src_dir.rglob("*"):
                if file_path.is_file():
                    # Skip unnecessary files
                    skip_patterns = [
                        "__pycache__", ".pyc", ".git", "node_modules",
                        ".venv", "venv", ".env", ".DS_Store"
                    ]
                    if any(p in str(file_path) for p in skip_patterns):
                        continue
                    
                    rel_to_src = file_path.relative_to(src_dir)
                    dest = f"{dst_dir}/{rel_to_src.as_posix()}"
                    operations.append(
                        CommitOperationAdd(
                            path_in_repo=dest,
                            path_or_fileobj=str(file_path),
                        )
                    )
                    file_count += 1
            print(f"  + {src_dir_rel}/ ({file_count} files) -> {dst_dir}/")
        else:
            print(f"  ! MISSING DIR: {src_dir_rel} (skipped)")
    
    # Upload everything in one commit
    total = len(operations)
    print(f"\n[*] Uploading {total} files to {repo_id}...")
    print("    (This may take a few minutes depending on your connection)\n")
    
    api.create_commit(
        repo_id=repo_id,
        repo_type="space",
        operations=operations,
        commit_message="Deploy HackOps Demo — Monolithic Docker (MariaDB + DVWA + Gradio)",
    )
    
    print(f"[✓] All {total} files uploaded successfully!")


def main():
    print("=" * 60)
    print("  🛡️  HackOps Demo — Deploy to Hugging Face Spaces")
    print("=" * 60)
    print(f"\nProject root: {PROJECT_ROOT}")
    print(f"Space name:   {SPACE_NAME}\n")
    
    # Step 1: Install dependencies
    install_hf_hub()
    
    # Step 2: Login
    username, api = login_to_hf()
    
    # Step 3: Create Space
    repo_id = create_space(username, api)
    
    # Step 4: Upload files
    upload_files(repo_id, api)
    
    # Step 5: Done!
    space_url = f"https://huggingface.co/spaces/{repo_id}"
    live_url = f"https://{username}-{SPACE_NAME.lower()}.hf.space"
    
    print("\n" + "=" * 60)
    print("  ✅ DEPLOYMENT COMPLETE!")
    print("=" * 60)
    print(f"\n  Space page:  {space_url}")
    print(f"  Live demo:   {live_url}")
    print(f"\n  ⏳ Hugging Face is now building your Docker image.")
    print(f"     This takes ~5-10 minutes on the first build.")
    print(f"\n  📺 Watch the build logs at:")
    print(f"     {space_url}?logs=build\n")


if __name__ == "__main__":
    main()
