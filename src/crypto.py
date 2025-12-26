
import hashlib
import sys
import os

# Add local libs to path
sys.path.append(os.path.join(os.getcwd(), '.gemini_libs'))

from ecdsa import SigningKey, VerifyingKey, Ed25519

def generate_keypair():
    """Generates a new ED25519 keypair."""
    signing_key = SigningKey.generate(curve=Ed25519)
    verify_key = signing_key.get_verifying_key()
    return signing_key, verify_key

def hash_content(content):
    """Hashes content using SHA-256. Returns BYTES."""
    if isinstance(content, str):
        content = content.encode('utf-8')
    return hashlib.sha256(content).digest()

def sign_content(signing_key, content_hash):
    """Signs the content hash using the signing key."""
    if isinstance(content_hash, str):
        content_hash = content_hash.encode('utf-8')
    signed = signing_key.sign(content_hash)
    return signed

def verify_signature(verify_key, content_hash, signed_content):
    """Verifies the signature."""
    if isinstance(content_hash, str):
        content_hash = content_hash.encode('utf-8')
    try:
        return verify_key.verify(signed_content, content_hash)
    except Exception:
        return False

def solve_pow(challenge_hash, context, difficulty=6):
    """
    Solves a Hashcash-like PoW with context.
    Finds a nonce such that hash(challenge_hash + context + nonce) starts with '0' * difficulty.
    Structure: SHA256(content_hash || context || nonce)
    """
    nonce = 0
    prefix = '0' * difficulty
    
    # Ensure inputs are bytes
    if isinstance(challenge_hash, str):
        challenge_hash = bytes.fromhex(challenge_hash) # Assuming if str it was hex
    
    if isinstance(context, str):
        context = context.encode('utf-8')
        
    while True:
        # Structure: content_hash (bytes) + context (bytes) + nonce (bytes)
        
        # New robust way:
        nonce_bytes = str(nonce).encode('ascii')
        
        h_obj = hashlib.sha256()
        h_obj.update(challenge_hash)
        h_obj.update(context)
        h_obj.update(nonce_bytes)
        
        digest_hex = h_obj.hexdigest()
        
        if digest_hex.startswith(prefix):
            return nonce, digest_hex
        nonce += 1

def verify_pow(challenge_hash, context, nonce, difficulty=6):
    """Verifies the PoW."""
    prefix = '0' * difficulty
    
    if isinstance(challenge_hash, str):
        challenge_hash = bytes.fromhex(challenge_hash)
        
    if isinstance(context, str):
        context = context.encode('utf-8')
        
    nonce_bytes = str(nonce).encode('ascii')
    
    h_obj = hashlib.sha256()
    h_obj.update(challenge_hash)
    h_obj.update(context)
    h_obj.update(nonce_bytes)
    
    digest_hex = h_obj.hexdigest()
    return digest_hex.startswith(prefix)
