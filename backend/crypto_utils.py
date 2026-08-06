from Crypto.PublicKey import RSA
from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.Random import get_random_bytes
from Crypto.Hash import SHA256, HMAC
from Crypto.Signature import pkcs1_15
import base64
import json

class CryptoUtils:
    @staticmethod
    def generate_rsa_keypair():
        key = RSA.generate(2048)
        private_key = key.export_key()
        public_key = key.publickey().export_key()
        return private_key, public_key

    @staticmethod
    def encrypt_rsa(public_key_pem, data):
        recipient_key = RSA.import_key(public_key_pem)
        cipher_rsa = PKCS1_OAEP.new(recipient_key, hashAlgo=SHA256)
        enc_data = cipher_rsa.encrypt(data)
        return base64.b64encode(enc_data).decode('utf-8')

    @staticmethod
    def decrypt_rsa(private_key_pem, b64_encrypted_data):
        private_key = RSA.import_key(private_key_pem)
        cipher_rsa = PKCS1_OAEP.new(private_key, hashAlgo=SHA256)
        enc_data = base64.b64decode(b64_encrypted_data)
        return cipher_rsa.decrypt(enc_data)

    @staticmethod
    def sign_message(private_key_pem, message):
        key = RSA.import_key(private_key_pem)
        h = SHA256.new(message.encode('utf-8'))
        signature = pkcs1_15.new(key).sign(h)
        return base64.b64encode(signature).decode('utf-8')

    @staticmethod
    def verify_signature(public_key_pem, message, b64_signature):
        key = RSA.import_key(public_key_pem)
        h = SHA256.new(message.encode('utf-8'))
        signature = base64.b64decode(b64_signature)
        try:
            pkcs1_15.new(key).verify(h, signature)
            return True
        except (ValueError, TypeError):
            return False

    @staticmethod
    def encrypt_aes_gcm(key, plaintext):
        # key should be bytes
        cipher = AES.new(key, AES.MODE_GCM)
        ciphertext, tag = cipher.encrypt_and_digest(plaintext.encode('utf-8'))
        return {
            'ciphertext_b64': base64.b64encode(ciphertext).decode('utf-8'),
            'nonce_b64': base64.b64encode(cipher.nonce).decode('utf-8'),
            'tag_b64': base64.b64encode(tag).decode('utf-8'),
            # Hex for visualization
            'ciphertext_hex': ciphertext.hex(),
            'nonce_hex': cipher.nonce.hex(),
            'tag_hex': tag.hex()
        }

    @staticmethod
    def decrypt_aes_gcm(key, b64_ciphertext, b64_nonce, b64_tag):
        try:
            ciphertext = base64.b64decode(b64_ciphertext)
            nonce = base64.b64decode(b64_nonce)
            tag = base64.b64decode(b64_tag)
            cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
            plaintext = cipher.decrypt_and_verify(ciphertext, tag)
            return {'status': 'success', 'plaintext': plaintext.decode('utf-8')}
        except (ValueError, KeyError) as e:
            return {'status': 'error', 'error': str(e)}  # Decryption failed

    @staticmethod
    def generate_hmac(key, message):
        h = HMAC.new(key, digestmod=SHA256)
        h.update(message.encode('utf-8'))
        return base64.b64encode(h.digest()).decode('utf-8')

    @staticmethod
    def verify_hmac(key, message, received_hmac):
        h = HMAC.new(key, digestmod=SHA256)
        h.update(message.encode('utf-8'))
        try:
            h.verify(base64.b64decode(received_hmac))
            return True
        except ValueError:
            return False
