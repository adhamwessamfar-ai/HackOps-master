import json
import random
import os

# ============================================================================
# CONFIGURATION
# ============================================================================

VULN_CLASSES = ["sql_injection", "xss"]
ACTION_TYPES = ["exploit", "scan", "patch"]
HOSTS = ["hackops.corp.internal", "shop.acme.io", "api.sec-prod.net"]

# ============================================================================
# MENTOR DATA GENERATION LOGIC
# ============================================================================

def generate_mentor_entry():
    vuln_class = random.choice(VULN_CLASSES)
    action_type = random.choice(ACTION_TYPES)
    url = f"http://{random.choice(HOSTS)}/index.php"
    
    # Simulate a scenario
    is_success = random.random() > 0.3 # 70% success rate in training data
    
    context = {
        "scenario": f"The agent is attempting a {action_type} action on {url} for {vuln_class}.",
        "target": url,
        "action": action_type,
        "vulnerability_type": vuln_class
    }
    
    if action_type == "exploit":
        if is_success:
            reasoning = f"The {action_type} was successful because the payload correctly bypassed the input validation for {vuln_class}."
            evaluation = "SUCCESS: The vulnerability was successfully exploited."
            score = 1.0
        else:
            reasoning = f"The {action_type} failed because the target application has a Web Application Firewall (WAF) blocking the payload."
            evaluation = "FAILURE: The exploit was blocked by security controls."
            score = 0.0
    elif action_type == "scan":
        reasoning = f"Scanning the target revealed potential injection points in the parameters. This is a crucial first step."
        evaluation = "SUCCESS: Reconnaissance completed."
        score = 0.8
    else: # patch
        reasoning = f"The security patch was applied to the source code, neutralizing the {vuln_class} vulnerability."
        evaluation = "SUCCESS: Vulnerability remediated."
        score = 1.0

    return {
        "instruction": "Evaluate the following security action and provide reasoning.",
        "context": context,
        "reasoning": reasoning,
        "response": {
            "evaluation": evaluation,
            "score": score,
            "mentor_id": "HackOps-Mentor-Mamba-8B"
        }
    }

def generate_mentor_dataset(num_examples=1000):
    dataset = []
    for _ in range(num_examples):
        dataset.append(generate_mentor_entry())
    return dataset

if __name__ == "__main__":
    output_path = "api/data/mentor_training_dataset.jsonl"
    os.makedirs("api/data", exist_ok=True)
    data = generate_mentor_dataset(1000)
    with open(output_path, "w") as f:
        for entry in data:
            f.write(json.dumps(entry) + "\n")
    print(f"Generated {len(data)} mentor training samples in {output_path}")
