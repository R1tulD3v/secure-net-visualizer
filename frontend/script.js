const API_URL = '/api';
const POLLING_INTERVAL = 2000;

import forge from 'node-forge';

// State
let sessionKey = null;
let isSecure = false;
let packetQueue = [];
const CLIENT_ID = 'Client_A';

// DOM Elements
const els = {
    log: document.getElementById('global-log'),
    senderHex: document.getElementById('sender-hex'),
    receiverLog: document.getElementById('receiver-log'),
    sniffer: document.getElementById('sniffer-content'),
    connLed: document.getElementById('conn-led'),
    secLed: document.getElementById('sec-led'),
    input: document.getElementById('message-input'),
    canvas: document.getElementById('network-canvas')
};

// --- Logger ---
const log = {
    info: (msg) => appendLog(msg, 'info'),
    tx: (msg) => appendLog(msg, 'tx'),
    rx: (msg) => appendLog(msg, 'rx'),
    alert: (msg) => appendLog(msg, 'alert')
};

function appendLog(msg, type) {
    const div = document.createElement('div');
    div.className = `log-entry ${type}`;
    const timestamp = new Date().toLocaleTimeString();
    div.innerText = `[${timestamp}] ${msg}`;
    els.log.prepend(div); // Newest on top
}

function arrayBufferToBase64(buffer) {
    let binary = '';
    const bytes = new Uint8Array(buffer);
    for (let i = 0; i < bytes.byteLength; i++) {
        binary += String.fromCharCode(bytes[i]);
    }
    return btoa(binary);
}

function bytesToBase64(bytes) {
    let binary = '';
    for (let i = 0; i < bytes.length; i++) {
        binary += String.fromCharCode(bytes[i]);
    }
    return btoa(binary);
}

function base64ToBytes(b64) {
    const binary = atob(b64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
        bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
}

function getJsonErrorSafe(e) {
    if (!e) return 'Unknown error';
    if (typeof e === 'string') return e;
    if (e instanceof Error) return e.message;
    try {
        return JSON.stringify(e);
    } catch {
        return String(e);
    }
}

// --- Network Animation (Canvas) ---
const ctx = els.canvas.getContext('2d');
let particles = [];

function resizeCanvas() {
    els.canvas.width = els.canvas.parentElement.clientWidth;
    els.canvas.height = els.canvas.parentElement.clientHeight;
}
window.addEventListener('resize', resizeCanvas);
resizeCanvas();

class Particle {
    constructor(type) {
        this.x = 10;
        this.y = els.canvas.height / 2;
        this.speed = 2 + Math.random() * 2;
        this.size = 4;
        this.color = type === 'secure' ? '#00ff41' : '#ffcc00';
        if (type === 'attack') this.color = '#ff0055';
    }
    update() {
        this.x += this.speed;
    }
    draw() {
        ctx.fillStyle = this.color;
        ctx.shadowBlur = 10;
        ctx.shadowColor = this.color;
        ctx.fillRect(this.x, this.y, this.size, this.size);
        ctx.shadowBlur = 0;
    }
}

function animate() {
    ctx.clearRect(0, 0, els.canvas.width, els.canvas.height);

    // Draw Nodes
    ctx.fillStyle = '#333';
    ctx.fillRect(0, els.canvas.height / 2 - 10, 20, 20); // Node A
    ctx.fillRect(els.canvas.width - 20, els.canvas.height / 2 - 10, 20, 20); // Node B

    // Draw Line
    ctx.strokeStyle = '#222';
    ctx.beginPath();
    ctx.moveTo(10, els.canvas.height / 2);
    ctx.lineTo(els.canvas.width - 10, els.canvas.height / 2);
    ctx.stroke();

    // Update Particles
    particles.forEach((p, i) => {
        p.update();
        p.draw();
        if (p.x > els.canvas.width - 20) {
            particles.splice(i, 1);
        }
    });

    requestAnimationFrame(animate);
}
animate();

// --- API Interactions ---

document.getElementById('handshake-btn').addEventListener('click', async () => {
    log.info("INITIATING HANDSHAKE...");
    try {
        // 1. Get Server Pub Key
        const r1 = await fetch(`${API_URL}/handshake/init`, { method: 'POST' });
        const d1 = await r1.json();
        const pubKey = d1.server_public_key;

        log.rx(`RECEIVED SERVER PUBKEY:\n${pubKey.substring(0, 50)}...`);

        // 2. Generate real AES-256 session key (32 bytes)
        const rawKey = forge.random.getBytesSync(32);
        sessionKey = new Uint8Array(rawKey.split('').map((c) => c.charCodeAt(0)));

        // 3. Encrypt session key with server public key (RSA-OAEP-SHA256)
        const serverPub = forge.pki.publicKeyFromPem(pubKey);
        const encryptedBytes = serverPub.encrypt(rawKey, 'RSA-OAEP', {
            md: forge.md.sha256.create(),
            mgf1: { md: forge.md.sha256.create() }
        });
        const encrypted_session_key = bytesToBase64(
            new Uint8Array(encryptedBytes.split('').map((c) => c.charCodeAt(0)))
        );

        // 4. Complete handshake with backend
        const r2 = await fetch(`${API_URL}/handshake/complete`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                client_id: CLIENT_ID,
                encrypted_session_key
            })
        });
        const d2 = await r2.json();
        if (!r2.ok) {
            throw new Error(d2?.error || 'Handshake failed');
        }

        isSecure = true;
        els.connLed.classList.remove('danger');
        els.connLed.classList.add('on');
        els.connLed.style.background = '#00ff41'; // Green

        els.secLed.classList.add('on');
        els.secLed.style.background = '#00ff41';

        log.info("HANDSHAKE COMPLETE. SECURE CHANNEL ESTABLISHED (AES-GCM-256).");
        log.info(`BACKEND SESSION OK FOR: ${d2.client_id}`);

    } catch (e) {
        isSecure = false;
        sessionKey = null;
        els.secLed.classList.remove('on');
        els.connLed.classList.add('danger');
        log.alert("HANDSHAKE FAILED: " + getJsonErrorSafe(e));
    }
});

// Hex Helper
function toHex(str) {
    let result = '';
    for (let i = 0; i < str.length; i++) {
        result += str.charCodeAt(i).toString(16).padStart(2, '0') + ' ';
    }
    return result.toUpperCase();
}

els.input.addEventListener('input', (e) => {
    els.senderHex.innerText = toHex(e.target.value) || "WAITING_FOR_INPUT...";
});

document.getElementById('send-btn').addEventListener('click', async () => {
    const text = els.input.value;
    if (!text) return;

    log.tx(`SENDING PAYLOAD: "${text}"`);

    // Animate
    particles.push(new Particle(isSecure ? 'secure' : 'normal'));

    // Construct Payload
    // In a real app we'd encrypt here. 
    // For this simulation, we send plaintext to the backend 
    // and the backend "simulates" the network transit modification.
    // Wait, the backend expects JSON.

    // If I want to "Show Real Encryption", I should probably ask the backend to encrypt it for me 
    // and return the ciphertext, then I "send" it?
    // Or I just send it and the backend *returns* the traffic log showing it was encrypted.

    // Let's send it as is.

    let content = text;

    if (isSecure && sessionKey) {
        // Encrypt plaintext using AES-GCM (WebCrypto)
        const nonce = crypto.getRandomValues(new Uint8Array(12));
        const key = await crypto.subtle.importKey('raw', sessionKey, { name: 'AES-GCM' }, false, ['encrypt']);
        const plaintextBytes = new TextEncoder().encode(text);
        const encrypted = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce }, key, plaintextBytes);
        const encryptedBytes = new Uint8Array(encrypted);
        const ciphertext = encryptedBytes.slice(0, encryptedBytes.length - 16);
        const tag = encryptedBytes.slice(encryptedBytes.length - 16);

        content = {
            ciphertext_b64: bytesToBase64(ciphertext),
            nonce_b64: bytesToBase64(nonce),
            tag_b64: bytesToBase64(tag)
        };
    }

    const payload = {
        sender_id: CLIENT_ID,
        recipient_id: 'Client_B',
        content
    };

    // If "Secure", we should be sending encrypted content. 
    // Since we can't encrypt in JS easily, we will simulate by "encoding" it 
    // and letting the backend traffic log show the "details".

    // actually, let's just send it.

    try {
        const r = await fetch(`${API_URL}/send`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload)
        });
        const d = await r.json();
        if (!r.ok) {
            log.alert(d?.error || 'SEND FAILED');
        }
    } catch (e) {
        log.alert('SEND FAILED: ' + getJsonErrorSafe(e));
    }

    els.input.value = '';
    els.senderHex.innerText = "WAITING_FOR_INPUT...";
});

// Configure Attack
document.getElementById('attack-mode').addEventListener('change', async (e) => {
    const mode = e.target.value;
    try {
        await fetch(`${API_URL}/admin/config`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ mode })
        });
        log.alert(`ATTACK MODE CHANGED TO: ${mode}`);
    } catch (e2) {
        log.alert(`ATTACK MODE CHANGE FAILED: ${getJsonErrorSafe(e2)}`);
    }
});

// Receiver Polling
setInterval(async () => {
    const auto = document.getElementById('auto-fetch').checked;
    if (!auto) return;

    const r = await fetch(`${API_URL}/receive?recipient_id=Client_B`);
    const msgs = await r.json();

    msgs.forEach(msg => {
        log.rx(`MESSAGE RECEIVED FROM ${msg.sender}`);
        const div = document.createElement('div');
        div.style.borderBottom = '1px solid #333';
        div.style.marginBottom = '5px';
        div.innerHTML = `<span style="color: #00ff41;">DECRYPTED:</span> ${JSON.stringify(msg.content)}`;
        els.receiverLog.appendChild(div);

        // Scroll to bottom
        els.receiverLog.scrollTop = els.receiverLog.scrollHeight;
    });
}, 2000);

// Traffic Sniffer Polling
setInterval(async () => {
    try {
        const r = await fetch(`${API_URL}/network/traffic`);
        const logs = await r.json();
    
        // Clear and rebuild (inefficient but fine for demo)
        els.sniffer.innerHTML = '';
    
        logs.slice().reverse().forEach(entry => {
            const div = document.createElement('div');
            div.className = 'log-entry';
            div.style.fontSize = '0.7rem';
            div.style.fontFamily = 'monospace';
            
            let contentDisplay = '';
            // Handle different log structures
            const msgObj = entry.original || entry; // Fallback
            
            if (msgObj && msgObj.content) {
                const c = msgObj.content;
                if (typeof c === 'object') {
                    // Check for new format (b64) or fallback
                    const cipher = c.ciphertext_b64 || c.ciphertext || c.ciphertext_hex;
                    if (cipher) {
                        contentDisplay = `<span style="color: yellow">CIPHER: ${cipher.substring(0, 20)}...</span>`;
                    } else if (c.ciphertext) { // Old format fallback
                        contentDisplay = `<span style="color: yellow">CIPHER: ${c.ciphertext.substring(0, 20)}...</span>`;
                    } else {
                        contentDisplay = `<span style="color: #666">[COMPLEX OBJECT]</span>`;
                    }
                } else {
                    contentDisplay = `<span style="color: #fff">'${c}'</span>`;
                }
            }
            
            div.innerHTML = `
                <span style="color: #888">${new Date(entry.timestamp * 1000).toLocaleTimeString()}</span>
                <span style="color: ${entry.action === 'INTERCEPTED' ? 'red' : '#00ccff'}">[${entry.action || 'TRAFFIC'}]</span>
                ${contentDisplay}
            `;
            els.sniffer.appendChild(div);
        });
    } catch(e) {
        // Silent fail or log to console
        console.error("Sniffer poll failed", e);
    }
}, 1000);

// Replay Setup
document.getElementById('replay-trigger').addEventListener('click', async () => {
    await fetch(`${API_URL}/admin/replay`, { method: 'POST' });
    log.alert("REPLAY ATTACK TRIGGERED!");
    particles.push(new Particle('attack'));
});
