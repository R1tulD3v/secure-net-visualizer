import time

class NetworkSimulator:
    def __init__(self):
        self.message_queue = []
        self.attack_mode = "NONE"  # NONE, EAVESDROP, MITM, REPLAY
        self.intercepted_logs = []
        self.replay_buffer = []
        self.traffic_log = [] # Store all traffic for visualization

    def configure_attack(self, mode):
        self.attack_mode = mode
        return f"Attack mode set to {mode}"

    def process_message(self, message_obj):
        """
        Process a message through the simulated network.
        message_obj: dict containing 'sender', 'recipient', 'content', 'type', etc.
        """
        # Log basic transit info
        log_entry = {
            "timestamp": time.time(),
            "original": message_obj.copy(),
            "action": "TRANSIT",
            "modified": False
        }

        # Eavesdropping Logic
        if self.attack_mode == "EAVESDROP":
            self.intercepted_logs.append({
                "type": "EAVESDROP",
                "content": message_obj,
                "timestamp": time.time()
            })
            log_entry['action'] = "INTERCEPTED"

        # MITM Logic
        if self.attack_mode == "MITM":
            # Simple simulation: Modify content if it's a string
            if isinstance(message_obj.get('content'), str):
                message_obj['content'] += " [MITM MODIFIED]"
            
            # If encrypted payload (dict with ciphertext), corrupt it to break integrity
            if isinstance(message_obj.get('content'), dict) and 'ciphertext_b64' in message_obj['content']:
                 # Corrupt the ciphertext
                 raw_cipher = message_obj['content']['ciphertext_b64']
                 # Flip last char effectively corrupting b64
                 message_obj['content']['ciphertext_b64'] = raw_cipher[:-1] + ('A' if raw_cipher[-1] != 'A' else 'B')

            log_entry['modified'] = True
            log_entry['final_payload'] = message_obj
            self.intercepted_logs.append({
                "type": "MITM",
                "original": log_entry['original'],
                "modified": message_obj,
                "timestamp": time.time()
            })

        # Replay Logic: Just store it for later replaying, pass original through
        if self.attack_mode == "REPLAY":
             self.replay_buffer.append(message_obj.copy())
             # In a real replay attack, the attacker holds it and sends later.
             # For this simulation, we'll store it and provide an API to "trigger" the replay.
        
        self.message_queue.append(message_obj)
        self.traffic_log.append(log_entry)
        return message_obj, log_entry

    def get_messages(self, recipient_id=None):
        # In a real queue, we pop. Here we might just return all for polling or pop.
        # Let's purge read messages for simplicity or return last N.
        # We'll return everything and let frontend filter, or pop.
        # Better: Pop everything for the recipient
        if recipient_id:
            # Filter messages meant for this recipient
            # (assuming broadcast/all for simplicity if not)
            msgs = [m for m in self.message_queue if m.get('recipient') == recipient_id or recipient_id == 'all']
            # Remove delivered
            self.message_queue = [m for m in self.message_queue if m not in msgs]
            return msgs
        
        msgs = list(self.message_queue)
        self.message_queue = [] # specific reading
        return msgs

    def get_logs(self):
        return self.intercepted_logs

    def trigger_replay(self):
        if not self.replay_buffer:
            return {"status": "error", "msg": "No messages in replay buffer"}
        
        # Replay the last captured message
        msg = self.replay_buffer[-1].copy()
        msg['is_replay'] = True # Internal flag, maybe not visible to receiver logic effectively unless checked
        self.message_queue.append(msg)
        return {"status": "success", "msg": "Replayed last message", "message": msg}

    def get_all_traffic(self):
        return self.traffic_log

    def clear(self):
        self.message_queue = []
        self.intercepted_logs = []
        self.replay_buffer = []
        self.traffic_log = []

network = NetworkSimulator()
