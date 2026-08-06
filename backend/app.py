from flask import Flask, request, jsonify
from flask_cors import CORS
import config
from network_simulator import network
from crypto_utils import CryptoUtils
import uuid
import time

import os

# In production the frontend is built with Vite into frontend/dist and served
# from here. Falls back to the raw frontend dir for convenience if not built.
_FRONTEND_DIST = os.path.join(os.path.dirname(__file__), '..', 'frontend', 'dist')
_STATIC_DIR = _FRONTEND_DIST if os.path.isdir(_FRONTEND_DIST) else '../frontend'
app = Flask(__name__, static_folder=_STATIC_DIR, static_url_path='')
CORS(app)
app.config.from_object(config.Config)

# In-memory store for simulation
# sessions = { client_id: { 'session_key': bytes, 'public_key': key, 'is_secure': bool } }
SESSIONS = {}
BLOCKED_IPS = set()

# Server's Asymmetric Identity
SERVER_PRIVATE, SERVER_PUBLIC = CryptoUtils.generate_rsa_keypair()

def is_blocked():
    return request.remote_addr in BLOCKED_IPS

@app.route('/')
def index():
    return app.send_static_file('index.html')

@app.route('/health', methods=['GET'])
def health():
    return jsonify({"status": "healthy"})

@app.route('/api/handshake/init', methods=['POST'])
def handshake_init():
    if is_blocked(): return jsonify({"error": "Blocked"}), 403
    
    # Client asks for Server's Public Key
    return jsonify({
        "server_public_key": SERVER_PUBLIC.decode('utf-8')
    })

@app.route('/api/handshake/complete', methods=['POST'])
def handshake_complete():
    """
    Client sends a generated AES Session Key, encrypted with Server's Public Key.
    """
    if is_blocked(): return jsonify({"error": "Blocked"}), 403
    
    data = request.json
    client_id = data.get('client_id')
    enc_session_key = data.get('encrypted_session_key')
    
    try:
        # Decrypt the session key using Server's Private Key
        session_key = CryptoUtils.decrypt_rsa(SERVER_PRIVATE, enc_session_key)
        
        # Store session
        SESSIONS[client_id] = {
            "session_key": session_key,
            "is_secure": True,
            "created_at": time.time()
        }
        
        return jsonify({"status": "secure_session_established", "client_id": client_id})
    except Exception as e:
        return jsonify({"error": "Handshake failed", "details": str(e)}), 400

@app.route('/api/send', methods=['POST'])
def send_message():
    if is_blocked(): return jsonify({"error": "Blocked"}), 403
    
    data = request.json
    print(f"SERVER RECEIVED DATA: {data}")
    client_id = data.get('sender_id')
    message_content = data.get('content') # Object: {ciphertext, nonce, tag} or String
    
    # 1. Pass through Network Simulator (Simulate Transit)
    # The network simulator modifies the message IN PLACE or returns a modified copy
    # We construct a full message object
    msg_obj = {
        "id": str(uuid.uuid4()),
        "sender": client_id,
        "recipient": data.get('recipient_id'),
        "content": message_content,
        "timestamp": time.time(),
        "signature": data.get('signature'), # Optional (for secure)
        "is_secure": False
    }

    # Attack Simulation Layer
    processed_msg, log_entry = network.process_message(msg_obj)
    
    # 2. Server/Backend Verification (The "Real" Receiver Logic simulated here for Active Defense)
    # If the session is supposed to be secure, we verify it.
    
    session = SESSIONS.get(client_id)
    if session and session.get('is_secure'):
        processed_msg['is_secure'] = True
        
        # ACTIVE DEFENSE: Verify Integrity
        try:
             # Expecting content to be dict with ciphertext
             content = processed_msg.get('content')
             
             if not isinstance(content, dict):
                 raise ValueError("Plaintext received in secure session")
             
             # Attempt Decrypt (Integrity Check)
             # Note: crypto_utils.decrypt_aes_gcm verifies the tag.
             # Expecting content to be dict with ciphertext_b64
             
             decryption_result = CryptoUtils.decrypt_aes_gcm(
                 session['session_key'],
                 content['ciphertext_b64'],
                 content['nonce_b64'],
                 content['tag_b64']
             )
             
             if decryption_result['status'] == 'error':
                 raise ValueError(f"Decryption failed (Integrity Check/Tag Mismatch): {decryption_result.get('error')}")
             
             plaintext = decryption_result['plaintext']
             
             # Also verify Digital Signature if provided (non-repudiation)
             # (For simplicity, we might skip RSA sign check on every msg and rely on AES-GCM for transport security)
             
        except Exception as e:
            # ATTACK DETECTED
            print(f"!!! ATTACK DETECTED: {e}")
            
            # Action: Destroy Session
            if client_id in SESSIONS:
                del SESSIONS[client_id]
            
            # Action: Log it in the network simulator too so it shows up in "Global Events"
            network.intercepted_logs.append({
                "type": "DEFENSE_TRIGGERED",
                "reason": str(e),
                "timestamp": time.time()
            })
            
            return jsonify({
                "status": "error", 
                "error": "Security Violation Detected. Protocol Mismatch or Tampering. Session Terminated."
            }), 400

    return jsonify({"status": "sent", "id": msg_obj['id']})

@app.route('/api/receive', methods=['GET'])
def receive_message():
    recipient = request.args.get('recipient_id')
    msgs = network.get_messages(recipient)
    return jsonify(msgs)

@app.route('/api/admin/config', methods=['POST'])
def admin_config():
    mode = request.json.get('mode')
    res = network.configure_attack(mode)
    return jsonify({"status": res})

@app.route('/api/admin/logs', methods=['GET'])
def admin_logs():
    return jsonify(network.get_logs())

@app.route('/api/network/traffic', methods=['GET'])
def network_traffic():
    return jsonify(network.get_all_traffic())

@app.route('/api/admin/replay', methods=['POST'])
def admin_replay():
    res = network.trigger_replay()
    return jsonify(res)

@app.route('/api/admin/reset', methods=['POST'])
def admin_reset():
    network.clear()
    global SESSIONS
    SESSIONS = {}
    return jsonify({"status": "System Reset"})

if __name__ == '__main__':
    port = int(os.environ.get('PORT', 5000))
    debug = os.environ.get('FLASK_DEBUG', '').lower() in ('1', 'true')
    app.run(debug=debug, host='0.0.0.0', port=port)
