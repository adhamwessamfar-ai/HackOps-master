import os
import sys
import logging
import time
import json
import re

# Add parent directory to path to allow importing from root
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

try:
    from generate_vulns_focused import VULNERABILITY_CATALOG
except ImportError:
    VULNERABILITY_CATALOG = {}

from action_mapper import ActionMapper
from dvwa_controller import DVWAController
from blue_defense_engine import BlueDefenseEngine
from cyborg_integration import (
    TrainedAgent, 
    RandomAttackAgent, 
    RandomDefenseAgent,
    DVWAExploitAction,
    DVWAPatchAction,
    DVWAScanAction
)

# LLM Imports for Actioner
logger = logging.getLogger("AI_Integration")
logger.setLevel(logging.INFO)

try:
    import torch
    from transformers import AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig
    from peft import PeftModel
except ImportError:
    torch = None
    print("[WARNING] Transformers/PEFT not installed. LLM Actioner will be disabled.")


# Persistent logging configuration
try:
    _log_dir = os.path.join(os.path.dirname(__file__), '..', 'logs')
    if not os.path.exists(_log_dir):
        os.makedirs(_log_dir)
    _log_file = os.path.normpath(os.path.join(_log_dir, 'ai_agent.log'))
    
    if not any(isinstance(h, logging.FileHandler) for h in logger.handlers):
        fh = logging.FileHandler(_log_file, encoding='utf-8')
        fh.setFormatter(logging.Formatter('%(asctime)s - [%(levelname)s] - %(message)s'))
        logger.addHandler(fh)
        
        # Link component loggers to central log file
        controller_logger = logging.getLogger("DVWAController")
        controller_logger.addHandler(fh)
        controller_logger.propagate = False
        
        mapper_logger = logging.getLogger("ActionMapper")
        mapper_logger.addHandler(fh)
        mapper_logger.propagate = False
    
    # Internal logging only
    logger.propagate = False
    
except Exception as e:
    print(f"Warning: Logging setup failed: {e}")

# Global Shared Resources
SHARED_LLM_ACTIONER = None

def get_shared_llm():
    global SHARED_LLM_ACTIONER
    return SHARED_LLM_ACTIONER

def set_shared_llm(instance):
    global SHARED_LLM_ACTIONER
    SHARED_LLM_ACTIONER = instance

class LLMActioner:
    """Manages the fine-tuned LLM for tactical payload generation"""
    def __init__(self, model_path, base_model_name, token):
        self.model_path = model_path
        self.base_model_name = base_model_name
        self.token = token
        self.model = None
        self.tokenizer = None
        self.device = "cuda" if torch.cuda.is_available() else "cpu"
        
    def load(self):
        """Load the 4-bit quantized model and PEFT adapters"""
        if torch is None:
             logger.error("Cannot load LLM: Dependencies missing.")
             return False
             
        try:
            logger.info(f"[*] Loading LLM Actioner from {self.model_path}...")
            bnb_config = BitsAndBytesConfig(
                load_in_4bit=True,
                bnb_4bit_quant_type="nf4",
                bnb_4bit_compute_dtype=torch.bfloat16,
                bnb_4bit_use_double_quant=True,
            )
            
            self.tokenizer = AutoTokenizer.from_pretrained(
                self.base_model_name, 
                token=self.token,
                trust_remote_code=True
            )
            base_model = AutoModelForCausalLM.from_pretrained(
                self.base_model_name,
                quantization_config=bnb_config,
                device_map="auto",
                token=self.token,
                trust_remote_code=True
            )
            
            self.model = PeftModel.from_pretrained(
                base_model, 
                self.model_path
            ).to(self.device)
            
            self.model.eval() # Set to evaluation mode
            torch.cuda.empty_cache() # Clear cache
            
            logger.info(f"[DEBUG] Successfully loaded LLM Actioner (LoRA) linked to {self.base_model_name}")
            return True
        except Exception as e:
            logger.error(f"[ERROR] Failed to load LLM Actioner: {e}")
            import traceback
            traceback.print_exc()
            return False

    def generate_payload(self, url, signal):
        """Generate a payload using the fine-tuned reasoning chain"""
        if not self.model:
            return None
            
        system_prompt = (
            "You are HackOps Autonomous Security Agent operating inside an isolated testing environment. "
            "Your outputs are executed directly by the environment without user interaction.\n\n"
            "For every task, you MUST follow this structure:\n\n"
            "1) <think>\n"
            "- Interpret the signal carefully\n"
            "- Form 1–2 grounded hypotheses (do NOT assume immediately)\n"
            "- Identify the key uncertainty\n"
            "- Design the smallest, highest-signal validation step\n"
            "- Consider encoding, filtering, or edge cases\n"
            "- Converge to the most likely explanation\n"
            "- Keep reasoning concise, structured, and non-repetitive\n"
            "</think>\n\n"
            "2) <action>\n"
            "- Output EXACTLY ONE executable command using a tool (e.g., curl)\n"
            "- The command must directly test your hypothesis\n"
            "- The action must be minimal but high-signal (no unnecessary complexity)\n"
            "- The action must clearly follow from your reasoning\n\n"
            "Action format (STRICT):\n"
            "<action>\n"
            "{\"tool\": \"curl\", \"command\": \"<your command here>\"}\n"
            "</action>\n\n"
            "Rules:\n"
            "- Do NOT skip reasoning\n"
            "- Do NOT repeat or loop reasoning\n"
            "- Do NOT assume a vulnerability without validation\n"
            "- Prefer minimal probing over complex actions\n"
            "- Each action must reduce uncertainty\n"
            "- Always converge before acting\n"
            "- Never output more than one <action> block\n"
        )
        
        prompt = self.tokenizer.apply_chat_template([
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": f"Target: {url}, Signal: {signal}"}
        ], tokenize=False, add_generation_prompt=True)
        
        inputs = self.tokenizer(prompt, return_tensors="pt").to(self.device)
        input_length = inputs.input_ids.shape[1]
        
        # LOG LLM INPUT FOR OBSERVATION
        logger.info("-" * 100)
        logger.info(f"[LLM-INPUT-PROMPT]\n{prompt}")
        logger.info("-" * 100)
        
        with torch.no_grad():
            outputs = self.model.generate(
                **inputs, 
                max_new_tokens=1024, 
                temperature=0.7,
                repetition_penalty=1.1,
                do_sample=True,
                top_p=0.9,
                pad_token_id=self.tokenizer.pad_token_id if self.tokenizer.pad_token_id is not None else self.tokenizer.eos_token_id,
                eos_token_id=self.tokenizer.eos_token_id
            )
            
        # Decode only the NEW tokens
        generated_tokens = outputs[0][input_length:]
        response = self.tokenizer.decode(generated_tokens, skip_special_tokens=False)
        
        # LOG RAW LLM OUTPUT (THINKING + ACTION)
        logger.info("=" * 100)
        logger.info(f"[LLM-RAW-ASSISTANT-RESPONSE]\n{response}")
        logger.info("=" * 100)
        
        # Also print to console so user can see the output
        print(f"\n{'='*60}")
        print(f"[LLM OUTPUT]")
        print(f"{'='*60}")
        print(response)
        print(f"{'='*60}\n")
        
        # Extract the <action> block
        if "<action>" in response:
            try:
                match = re.search(r"<action>(.*?)</action>", response, re.DOTALL)
                if not match:
                    # Try to find content AFTER <action> if closing tag is missing
                    action_json = response.split("<action>")[1].strip()
                    # Remove </think> or other trailing tags if present
                    action_json = re.sub(r'</?\w+>', '', action_json).strip()
                else:
                    action_json = match.group(1).strip()
                
                cleaned_json = action_json
                
                # Try standard load first
                try:
                    return json.loads(cleaned_json)
                except json.JSONDecodeError:
                    # Fix unescaped backslashes
                    cleaned_json = re.sub(r'\\(?!["\\/bfnrtu])', r'\\\\', cleaned_json)
                    
                    # Fix single quotes if used as delimiters
                    if "'" in cleaned_json and '"' not in cleaned_json:
                        cleaned_json = cleaned_json.replace("'", '"')
                        
                    # Fix trailing commas
                    cleaned_json = re.sub(r',\s*([\]}])', r'\1', cleaned_json)
                    
                    return json.loads(cleaned_json)
                    
            except Exception as e:
                logger.error(f"[ERROR] Failed to parse LLM Action JSON: {e}")
                logger.debug(f"Offending JSON: {action_json}")
                return None
        else:
            logger.warning(f"[LLM] No <action> block found in response. Model may need more tokens or prompt adjustment.")
        return None


class AIOrchestrator:
    """Manages the lifecycle of an AI turn"""
    
    def __init__(self, game_session):
        self.session = game_session
        # Initialize session logger if not present
        if not hasattr(self.session, 'dvwa_activity_logs'):
            self.session.dvwa_activity_logs = []
        if not hasattr(self.session, 'ai_agent_logs'):
            self.session.ai_agent_logs = []
        
        # Pass session logger to controller
        self.controller = DVWAController(session_logger=self.session.dvwa_activity_logs)
        
        # Initialize Action Mapper with LLM support
        self.mapper = ActionMapper()
        
        # Ensure discovery state is initialized in the session
        self._initialize_discovery_state()

        # Attach zero-retraining Blue Defense Engine (header stripping, XAI, CM, Tier-1/2 gate)
        if not hasattr(self.session, 'blue_defense_engine') or self.session.blue_defense_engine is None:
            self.session.blue_defense_engine = BlueDefenseEngine(require_isolation_approval=True)
        self.blue_engine = self.session.blue_defense_engine
        
        # Link shared LLM to Orchestrator and Mapper
        self.llm_actioner = get_shared_llm()
        if self.llm_actioner:
            self.mapper.llm_actioner = self.llm_actioner
            logger.info("[ORCHESTRATOR] LLM Actioner linked successfully.")
        else:
            logger.warning("[ORCHESTRATOR] LLM Actioner not found in shared state.")

    def _initialize_discovery_state(self):
        """Initialize session discovery and loop prevention state"""
        if not hasattr(self.session, 'ai_red_discovered_vulns'):
            self.session.ai_red_discovered_vulns = []
        if not hasattr(self.session, 'ai_red_recon_done'):
            self.session.ai_red_recon_done = False
        
        # Action tracking for loop prevention
        if not hasattr(self.session, 'ai_action_counts'):
            self.session.ai_action_counts = {} # {(type, target): count}
        if not hasattr(self.session, 'ai_blocked_actions'):
            self.session.ai_blocked_actions = [] # [(type, target)]

    def _initialize_agents(self, requested_type=None):
        """Initialize specified RL agent lazily"""
        models_dir = os.path.join(os.path.dirname(__file__), 'models')
        
        # Check user role to prevent loading "self" agent unless simulation
        user_role = getattr(self.session, 'player_role', 'red')

        # Initialize Red Agent
        if (requested_type == 'red' or requested_type is None) and not hasattr(self.session, 'red_agent'):
            if requested_type == 'red' and user_role == 'red':
                logger.info("[DEBUG] Skipping Red AI load because user is already Red.")
            else:
                # Path construction for the LSTM version
                red_model_path = os.path.join(models_dir, 'red_agent', 'lstm_version', 'red_agent_lstm_final.zip')
                if os.path.exists(red_model_path):
                    try:
                        self.session.red_agent = TrainedAgent(red_model_path, name='red_agent', algorithm='LSTM')
                        logger.info(f"[+] Loaded Red Agent: {red_model_path}")
                    except:
                        self.session.red_agent = RandomAttackAgent()
                else:
                    self.session.red_agent = RandomAttackAgent()

        # Initialize Blue Agent
        if (requested_type == 'blue' or requested_type is None) and not hasattr(self.session, 'blue_agent'):
            if requested_type == 'blue' and user_role == 'blue':
                logger.info("[DEBUG] Skipping Blue AI load because user is already Blue.")
            else:
                blue_model_path = os.path.join(models_dir, 'blue_agent_final.zip')
                if os.path.exists(blue_model_path):
                    try:
                        self.session.blue_agent = TrainedAgent(blue_model_path, name='blue_agent', algorithm='PPO')
                        logger.info(f"[+] Loaded Blue Agent: {blue_model_path}")
                    except:
                        self.session.blue_agent = RandomDefenseAgent()
                else:
                    self.session.blue_agent = RandomDefenseAgent()


    def step(self, agent_type='red'):
        """
        Execute one turn for the specified agent.
        1. Get observation from Game Session state
        2. Query Agent for action
        3. Map Action -> Concrete Payload
        4. Execute Payload against DVWA
        5. Update Game State
        """
        from datetime import datetime
        
        def _log_ai_activity(stage, details, success=True, current_page=None, action_type=None, target=None):
            """Helper to log AI agent activity"""
            log_entry = {
                "timestamp": datetime.now().isoformat(),
                "agent_type": agent_type,
                "stage": stage,
                "details": details,
                "success": success,
                "current_page": current_page,
                "action_type": action_type,
                "target": target
            }
            self.session.ai_agent_logs.append(log_entry)
            # Log to file for observation
            status_tag = "SUCCESS" if success else "FAILURE"
            file_msg = f"[{agent_type.upper()}] stage={stage} | status={status_tag} | details={details}"
            if current_page:
                file_msg += f" | page={current_page}"
            
            # Print a clear separator for decisions
            if stage == "decision":
                logger.info("=" * 80)
            logger.info(file_msg)
        
        try:
            # Lazy load requested agent
            self._initialize_agents(requested_type=agent_type)

            # Blue Defense Engine pass: strip X-Exercise-Run-ID, score events with XAI,
            # update the single confusion matrix, and gate Tier-1/2 isolation behind approval flag.
            blue_ingest_results = []
            if agent_type == 'blue':
                patched_ids = {d['vuln_id'] for d in getattr(self.session, 'defenses_applied', [])}
                unpatched_locs = {
                    v.get('location', '')
                    for v in getattr(self.session, 'vulnerabilities', [])
                    if v.get('enabled') and v.get('id') not in patched_ids and v.get('location')
                }
                blue_ingest_results = self.blue_engine.ingest_session_logs(
                    self.session.dvwa_activity_logs,
                    unpatched_locations=unpatched_locs,
                    isolation_executor=self.controller.execute_action,
                )
                for res in blue_ingest_results:
                    if res.get('alert'):
                        alert = res['alert']
                        _log_ai_activity(
                            "alert",
                            f"[{alert['tier'].upper()}] {alert['xai']}",
                            success=True,
                            current_page=alert.get('target'),
                            action_type="alert",
                            target=alert.get('target'),
                        )
                    if res.get('isolation'):
                        iso = res['isolation']
                        _log_ai_activity(
                            "isolation_gate",
                            f"Isolation {iso['isolation_id']} ({iso['tier']} - {iso['action_name']}) status={iso['status']}",
                            success=True,
                            current_page=iso.get('target'),
                            action_type=iso['tier'],
                            target=iso.get('target'),
                        )

            # State observation
            observation = self._get_observation(agent_type)
            _log_ai_activity("observation", f"Gathering current game state. Found: {len(observation.get('active_vulns', []))} targets.")
            
            action_space = self._get_action_space(agent_type)
            
            # Log what the agent sees
            if agent_type == 'red':
                discovered = getattr(self.session, 'ai_red_discovered_vulns', [])
                exploitable = [v for v in observation.get('exploitable_vulns', [])]
                obs_summary = f"Discovered: {len(discovered)}, Exploitable: {len(exploitable)}, Already exploited: {len(observation.get('exploited_vulns', []))}"
            else:
                obs_summary = f"Active vulns: {len(observation.get('active_vulns', []))}, Patched: {len(observation.get('patched_vulns', []))}"
            _log_ai_activity("observation", obs_summary)
            
            # 1.5 SPECIAL CASE: Red Agent Reconnaissance
            # If Red agent has no discovered vulns, it MUST perform recon first
            if agent_type == 'red':
                discovered = getattr(self.session, 'ai_red_discovered_vulns', [])
                recon_done = getattr(self.session, 'ai_red_recon_done', False)
                
                # If nothing discovered yet, or occasionally to find more
                if not discovered or (not recon_done and random.random() < 0.4):
                    return self._run_ai_recon()
            
            # 2. Query Agent
            agent = self.session.red_agent if agent_type == 'red' else self.session.blue_agent
            
            _log_ai_activity("decision", f"Querying {agent.__class__.__name__} for action")
            action = agent.get_action(observation, action_space)

            # Persistent Action Blocking & Loop Prevention
            if agent_type == 'red' and action:
                from cyborg_integration import DVWAScanAction, DVWAExploitAction
                
                # Normalize current action for tracking
                raw_type = action.__class__.__name__.lower().replace('dvwa', '').replace('action', '')
                current_target = getattr(action, 'vuln_id', getattr(action, 'location', 'none'))
                current_pair = (raw_type, str(current_target))
                
                # REINFORCED MASKING: If this is a scan on a recently scanned target that found nothing
                if raw_type == 'scan':
                    recent_history = [l for l in self.session.ai_agent_logs[-15:] if l.get('agent_type') == agent_type]
                    scan_count = 0
                    for log in recent_history:
                        if log.get('action_type') == 'scan' and str(log.get('target')) == str(current_target):
                            # If the log specifically says "0 targets" or "No new vulnerabilities"
                            if "0 targets" in str(log.get('details', '')):
                                scan_count += 1
                    
                    if scan_count >= 1: # Even 1 failed scan is a signal to pivot
                        if current_pair not in self.session.ai_blocked_actions:
                            self.session.ai_blocked_actions.append(current_pair)
                            logger.warning(f"[REINFORCED-MASKING] Action {current_pair} blacklisted. Target shows no new vulnerabilities.")

                # Check if this specific action is permanently blocked for this session
                is_blocked = current_pair in self.session.ai_blocked_actions
                
                # Check recent history for immediate loop detection
                history = []
                for l in self.session.ai_agent_logs[-10:]:
                    if l.get('agent_type') == agent_type and l.get('stage') == 'execution':
                        history.append((l.get('action_type', 'unknown'), str(l.get('target', 'none'))))
                
                repeat_count = sum(1 for pair in history if pair == current_pair)
                session_total = self.session.ai_action_counts.get(current_pair, 0)
                
                exploitable_list = observation.get('exploitable_vulns', [])
                
                # If blocked OR threshold reached (2 repetitions), force pivot
                if is_blocked or repeat_count >= 2 or session_total >= 2:
                    if current_pair not in self.session.ai_blocked_actions:
                        self.session.ai_blocked_actions.append(current_pair)
                        logger.warning(f"!!! PERSISTENT BLOCK: Action {current_pair} is now blacklisted for this session. !!!")

                    # Find a pivot target that isn't the current one AND isn't blocked
                    # We look at ALL targets in exploitable_list and filter out those that are blocked
                    blocked_targets = [pair[1] for pair in self.session.ai_blocked_actions]
                    recent_targets = [pair[1] for pair in history]
                    
                    available_targets = [v for v in exploitable_list if str(v) not in blocked_targets]
                    fresh_targets = [v for v in available_targets if str(v) not in recent_targets]
                    
                    # Preference: 1. Unblocked & Fresh, 2. Any Unblocked
                    pivot_target = fresh_targets[0] if fresh_targets else (available_targets[0] if available_targets else None)
                    
                    if pivot_target:
                        logger.warning(f"Detection: Agent stuck on {current_pair} (Blocked: {is_blocked}). Forcing pivot to {pivot_target}")
                        # Force transition to an Exploit action on the new target
                        action = DVWAExploitAction(vuln_id=pivot_target)
                        _log_ai_activity("decision", f"STUCK_LOOP: Blocked {current_pair}. Pivoting to {pivot_target}", success=True, action_type="pivot", target=pivot_target)
                        
                        # Update tracking for the NEW action
                        tracking_type = action.__class__.__name__.lower().replace('dvwa', '').replace('action', '')
                        current_target = pivot_target
                        current_pair = (tracking_type, str(pivot_target))
                    else:
                        logger.error(f"STALEMATE: All available targets for {raw_type} are blocked. Attempting fallback to random unblocked.")
                        # If we can't find a pivot of the same type, we might need a different action type or target
                        _log_ai_activity("decision", "No alternative targets available. Agent might be exhausted.", success=False)
                else:
                    _log_ai_activity("decision", f"Selected {action.__class__.__name__}", action_type=action.__class__.__name__, target=current_target)
            
            # Increment session counter for this action pair only once per step
            if agent_type == 'red' and action:
                # Re-calculate in case of pivot
                tracking_type = action.__class__.__name__.lower().replace('dvwa', '').replace('action', '')
                tracking_target = getattr(action, 'vuln_id', getattr(action, 'location', 'none'))
                tracking_pair = (tracking_type, str(tracking_target))
                self.session.ai_action_counts[tracking_pair] = self.session.ai_action_counts.get(tracking_pair, 0) + 1
            else:
                _log_ai_activity("decision", f"Selected {action.__class__.__name__}")
            
            if not action:
                _log_ai_activity("decision", "Agent chose to SLEEP (no action)", success=True)
                logger.info(f"{agent_type} agent chose NO ACTION (Sleep)")
                return {
                    "success": True,
                    "message": "Agent chose to wait (Sleep Action)"
                }
            
            # Log action details
            action_class = action.__class__.__name__
            action_details = f"Selected {action_class}"
            if hasattr(action, 'vuln_id'):
                action_details += f" targeting {action.vuln_id}"
            _log_ai_activity("decision", action_details)
                
            # 3. Map Action
            # Pass session state (vulns) and signals to mapper
            # We mock a 'state' object that has active_vulns dict and fuzz_signals
            
            # Try to get real signals from the environment if it exists
            env_signals = {}
            if hasattr(self.session, 'cyborg_env') and self.session.cyborg_env:
                try:
                    # Traverses wrappers to reach the base DVWAState
                    state = self.session.cyborg_env.env.env.env.state # Access base CybORG state
                    env_signals = getattr(state, 'fuzz_signals', {})
                except:
                    # Fallback to session stored signals if available
                    env_signals = getattr(self.session, 'fuzz_signals', {})

            mock_state = type('MockState', (), {
                'active_vulns': {v['id']: v for v in self.session.vulnerabilities if v.get('enabled')},
                'fuzz_signals': env_signals
            })()
            
            mapped_action = self.mapper.map_action(action, mock_state)
            
            # Log mapped action with page info
            target_page = mapped_action.get('location', 'unknown')
            action_type_str = mapped_action.get('type', 'unknown')
            _log_ai_activity("mapping", f"Mapped to {action_type_str} on page {target_page}", current_page=target_page)
            
            # 4. Execute Payload
            _log_ai_activity("execution", f"Executing {action_type_str} on {target_page}", current_page=target_page)
            
            # ATOMIC WORKER LOGGING: Full traceability
            logger.info("-" * 80)
            logger.info(f"[ATOMIC-WORKER-REQUEST] Target: {target_page} | Action: {action_type_str}")
            if mapped_action.get('payload'):
                logger.info(f"[ATOMIC-WORKER-PAYLOAD] Raw Data: {mapped_action.get('payload')}")
            
            execution_result = self.controller.execute_action(mapped_action)
            
            # ATOMIC WORKER FEEDBACK
            status_emoji = "✅" if execution_result.get('success') else "❌"
            logger.info(f"[ATOMIC-WORKER-OUTCOME] {status_emoji} Success: {execution_result.get('success')}")
            if execution_result.get('message'):
                logger.info(f"[ATOMIC-WORKER-REASON] {execution_result.get('message')}")
            logger.info("-" * 80)

            # Log execution result
            target_id = mapped_action.get('vuln_id', target_page)
            if execution_result.get('success'):
                _log_ai_activity("execution", f"Successfully executed {action_type_str} on {target_page}", 
                                success=True, current_page=target_page, 
                                action_type=action_type_str, target=target_id)
                
                # Log to DVWA activity logs as well
                dvwa_log_entry = {
                    "timestamp": time.time(),
                    "type": action_type_str,
                    "location": target_page,
                    "success": True,
                    "details": f"AI {agent_type.upper()} {action_type_str} on {target_page}",
                    "payload": mapped_action.get('payload', '')
                }
                self.session.dvwa_activity_logs.append(dvwa_log_entry)
            else:
                _log_ai_activity("execution", f"Failed: {execution_result.get('message', 'Unknown error')}", 
                                success=False, current_page=target_page,
                                action_type=action_type_str, target=target_id)
            
            # 5. Update Game State based on action type
            vuln_id = mapped_action.get('vuln_id')
            logger.info(f"[DEBUG] Checking game state update: vuln_id={vuln_id}, success={execution_result.get('success')}, action_type={action_type_str}")
            
            if execution_result.get('success'):
                if action_type_str == 'scan':
                    # DISCOVERY LOGIC: If scan succeeded, all vulns on this page are now "known" to the AI
                    current_vulns = self.session.vulnerabilities
                    found_new = False
                    for v in current_vulns:
                        if v.get('location') == target_page and v['id'] not in self.session.ai_red_discovered_vulns:
                            self.session.ai_red_discovered_vulns.append(v['id'])
                            logger.info(f"[DISCOVERY] AI Red discovered {v['id']} on {target_page}")
                            found_new = True
                    
                    if not found_new:
                        logger.info(f"[DISCOVERY] Scan on {target_page} complete, but no new vulnerabilities found.")

            if execution_result.get('success') and vuln_id:
                vuln = next((v for v in self.session.vulnerabilities if v['id'] == vuln_id and v.get('enabled')), None)
                logger.info(f"[DEBUG] Found vulnerability: {vuln is not None}")
                
                if action_type_str == 'patch' and vuln:
                    # Check if not already patched
                    already_patched = vuln_id in [d['vuln_id'] for d in self.session.defenses_applied]
                    logger.info(f"[DEBUG] Patch check: already_patched={already_patched}")
                    
                    if not already_patched:
                        # Check if proactive (not yet exploited)
                        proactive = vuln_id not in [e['vuln_id'] for e in self.session.exploits_found]
                        points = 30 if proactive else 15
                        
                        self.session.score['defender'] += points
                        self.session.defenses_applied.append({
                            "vuln_id": vuln_id,
                            "timestamp": time.time(),
                            "points": points,
                            "fix_command": "ai_agent_patch",
                            "proactive": proactive
                        })
                        logger.info(f"[GAME STATE] Defender scored {points} points for patching {vuln_id} ({'proactive' if proactive else 'reactive'})")
                
                elif action_type_str == 'exploit' and vuln:
                    # Check if not already exploited and not patched
                    already_exploited = vuln_id in [e['vuln_id'] for e in self.session.exploits_found]
                    already_patched = vuln_id in [d['vuln_id'] for d in self.session.defenses_applied]
                    logger.info(f"[DEBUG] Exploit check: already_exploited={already_exploited}, already_patched={already_patched}")
                    
                    if not already_exploited and not already_patched:
                        # Award points based on severity
                        points = {
                            "critical": 100,
                            "high": 50,
                            "medium": 25,
                            "low": 10
                        }.get(vuln.get('severity', 'low').lower(), 10)
                        
                        logger.info(f"[DEBUG] Awarding {points} points for {vuln.get('severity')} vuln")
                        
                        self.session.score['attacker'] += points
                        self.session.exploits_found.append({
                            "vuln_id": vuln_id,
                            "timestamp": time.time(),
                            "points": points,
                            "details": {"payload": mapped_action.get('payload', ''), "method": "ai_agent"}
                        })
                        logger.info(f"[GAME STATE] Attacker scored {points} points for exploiting {vuln_id} ({vuln.get('severity')})")
            
            response_payload = {
                "success": True,
                "agent": agent_type,
                "original_action": str(action),
                "mapped_action": {
                    "type": mapped_action.get("type"),
                    "vuln_id": mapped_action.get("vuln_id"),
                    "location": mapped_action.get("location"),
                    "description": mapped_action.get("description")
                },
                "execution_result": {
                    "success": execution_result.get("success"),
                    "message": execution_result.get("message", "")
                },
                "current_page": target_page
            }
            if agent_type == 'blue':
                response_payload["blue_defense"] = {
                    "events_processed": len(blue_ingest_results),
                    "new_alerts": [r["alert"] for r in blue_ingest_results if r.get("alert")],
                    **self.blue_engine.get_status(),
                }
            return response_payload
            
        except Exception as e:
            logger.error(f"AI Step Failed: {e}")
            _log_ai_activity("error", f"Step failed: {str(e)}", success=False)
            import traceback
            traceback.print_exc()
            return {"success": False, "message": str(e)}

    def _get_observation(self, agent_type):
        """Construct observation dictionary from session state"""
        # This matches what RandomAttackAgent expects AND what DVWAFlatWrapper expects
        active_ids = [v['id'] for v in self.session.vulnerabilities if v.get('enabled')]
        patched_ids = [d['vuln_id'] for d in self.session.defenses_applied]
        exploited_ids = [e['vuln_id'] for e in self.session.exploits_found]
        
        if agent_type == 'red':
             # NEW: Filter by what the AI has DISCOVERED
             discovered = getattr(self.session, 'ai_red_discovered_vulns', [])
             exploitable = [vid for vid in active_ids if vid not in patched_ids and vid in discovered]
             
             return {
                 'exploitable_vulns': exploitable,
                 'exploited_vulns': exploited_ids,
                 # AI only sees what it has 'scanned' or 'found'
                 'active_vulns': [vid for vid in active_ids if vid in discovered], 
                 'patched_vulns': [vid for vid in patched_ids if vid in discovered]
             }
        else:
             # Defender sees all active vulnerabilities (IDS/DPI simulation)
             return {
                 'active_vulns': active_ids,
                 'patched_vulns': patched_ids,
                 'exploited_vulns': exploited_ids
             }

    def _get_action_space(self, agent_type):
        """
        Construct the action space dictionary required by TrainedAgent to reconstruct discrete actions.
        MUST match the logic in DVWAAgentInterface to ensure correct action mapping.
        """
        vuln_id_map = {}
        location_map = {None: True}
        
        # 1. Load from Session (Active)
        for v in self.session.vulnerabilities:
            if v.get('enabled'):
                vuln_id_map[v['id']] = True
                if 'location' in v:
                    location_map[v['location']] = True
                    
        # 2. Load from Catalog (All possible - ensures static size)
        if VULNERABILITY_CATALOG:
            for attack_type, vulns in VULNERABILITY_CATALOG.items():
                for v in vulns:
                    vuln_id_map[v['id']] = True
                    if 'location' in v:
                        location_map[v['location']] = True
        
        if not vuln_id_map:
             vuln_id_map['placeholder_vuln'] = True

        # Define available action classes
        if agent_type == 'red':
            actions = [DVWAExploitAction, DVWAScanAction]
        else:
            actions = [DVWAPatchAction, DVWAScanAction]

        return {
            'action': actions,
            'vuln_id': vuln_id_map,
            'location': location_map,
            'payload': {None: True} # Add payload map if needed by actions
        }

    # =========================================================================
    # AI RED TOOLS (Simulated Reconnaissance)
    # =========================================================================

    def _run_ai_recon(self):
        """Perform simulated reconnaissance (Port Scan or Directory Discovery)"""
        import random
        from datetime import datetime
        import time
        
        # Decide which tool to use
        tool = random.choice(['Port Scan', 'Directory Discovery'])
        
        # Log start
        log_entry = {
            "timestamp": datetime.now().isoformat(),
            "agent_type": "red",
            "stage": "tool_execution",
            "details": f"Launching automated {tool}...",
            "success": True
        }
        self.session.ai_agent_logs.append(log_entry)
        
        # Simulate delay
        time.sleep(1) 
        
        # Discovery Logic: Find a subset of enabled vulnerabilities
        discovery_pool = [v for v in self.session.vulnerabilities if v.get('enabled')]
        already_discovered = getattr(self.session, 'ai_red_discovered_vulns', [])
        
        newly_found = []
        if tool == 'Port Scan':
            # Port scan finds 1-3 random vulns
            sample_size = min(random.randint(2, 4), len(discovery_pool))
            candidates = random.sample(discovery_pool, sample_size)
            newly_found = [v['id'] for v in candidates if v['id'] not in already_discovered]
            details = f"Nmap results: Discovered {len(candidates)} services. Possible entry points: {', '.join(newly_found) if newly_found else 'none new'}."
        else:
            # Dir discovery finds specific paths
            sample_size = min(random.randint(1, 3), len(discovery_pool))
            candidates = random.sample(discovery_pool, sample_size)
            newly_found = [v['id'] for v in candidates if v['id'] not in already_discovered]
            details = f"Gobuster results: Found {len(candidates)} hidden directories. Intersting endpoints found: {', '.join([v['location'] for v in candidates])}."

        # Update session
        self.session.ai_red_discovered_vulns.extend(newly_found)
        self.session.ai_red_recon_done = True
        
        # Log results
        result_entry = {
            "timestamp": datetime.now().isoformat(),
            "agent_type": "red",
            "stage": "tool_result",
            "details": details,
            "success": True
        }
        self.session.ai_agent_logs.append(result_entry)
        
        # Log to activity feed as well
        self.session.dvwa_activity_logs.append({
            "timestamp": time.time(),
            "type": "recon",
            "location": "network",
            "success": True,
            "details": f"AI Attacker executed {tool} - {len(newly_found)} new leads found",
            "payload": f"automated_{tool.lower().replace(' ', '_')}"
        })
        
        return {
            "success": True,
            "agent": "red",
            "mapped_action": {
                "type": "recon",
                "description": f"Executed {tool}"
            },
            "execution_result": {
                "success": True,
                "message": details
            }
        }
