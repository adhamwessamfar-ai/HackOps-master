---
title: HackOps - AI-Powered Cybersecurity Training
emoji: 🛡️
colorFrom: red
colorTo: purple
sdk: docker
app_port: 7860
pinned: true
license: mit
---

# 🛡️ HackOps: AI-Powered Cybersecurity Training Platform

An interactive cybersecurity training platform that pits AI Red Team agents against human Blue Team defenders on a live vulnerable web application (SecureShop/DVWA).

## Features
- **LLM Red Actioner**: A fine-tuned Qwen2.5-7B model that generates tactical exploit payloads with full reasoning chains (`<think>` → `<action>`)
- **RL Brain**: LSTM-based reinforcement learning agent trained via CybORG for autonomous attack planning
- **Live DVWA Target**: A real PHP e-commerce app with randomized vulnerabilities (SQLi, XSS, LFI, RCE, SSRF)
- **Real-time Scoring**: Severity-based point system (Critical: 100, High: 50, Medium: 25, Low: 10)

## Architecture
```
┌─────────────┐     ┌──────────────┐     ┌─────────────────┐
│  Gradio UI  │────▶│  Python API  │────▶│  DVWA Target    │
│  (Port 7860)│     │  (Flask)     │     │  (Apache + PHP) │
└─────────────┘     └──────┬───────┘     └────────┬────────┘
                           │                      │
                    ┌──────▼───────┐        ┌─────▼──────┐
                    │  LLM (GGUF)  │        │  MariaDB   │
                    │  Red Actioner│        │  (Local)   │
                    └──────────────┘        └────────────┘
```

## Tech Stack
- **AI**: Qwen2.5-7B (GGUF Q4_K_M), Stable-Baselines3, CybORG
- **Backend**: Flask, Python 3
- **Target**: PHP 8.1, Apache, MariaDB
- **Frontend**: Gradio (Demo) / React (Full Version)
