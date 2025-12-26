
import sys
import os
import time

# Add local libs to path
sys.path.append(os.path.join(os.getcwd(), '.gemini_libs'))

from crypto import generate_keypair, hash_content, sign_content, verify_signature, solve_pow, verify_pow
from merkle import MerkleTree

def main():
    print("=== HWEB Proof of Concept Simulation ===\n")
    
    # 0. Global configs
    difficulty = 4
    platform_id = "HAPS_SIM"

    # 1. Setup Identities
    print("[1] Setting up identities...")
    user_signing_key, user_verify_key = generate_keypair()
    platform_signing_key, platform_verify_key = generate_keypair()
    print("    User Identity created.")
    print("    Platform Identity created.\n")

    # 2. User creates a post
    print("[2] User creating a post...")
    post_content = "Hello HWEB! This is a verified human post."
    post_metadata = f"timestamp={int(time.time())}"
    post_metadata = f"timestamp={int(time.time())}"
    
    print(f"    Content: {post_content}")
    print(f"    Metadata: {post_metadata}")

    # 3. Hashing
    full_content = f"{post_content}|{post_metadata}"
    content_hash = hash_content(full_content)
    print(f"    Content Hash (hex): {content_hash.hex()}")

    # 4. Proof of Work
    print(f"    Solving Proof of Work (difficulty={difficulty})...")
    # Context: platform_id || user_public_key || metadata
    context_str = f"{platform_id}{user_verify_key.to_string().hex()}{post_metadata}"
    
    nonce, pow_hash = solve_pow(content_hash, context_str, difficulty=difficulty)
    print(f"    PoW Solved! Nonce: {nonce}, Hash: {pow_hash}")

    # 5. Signing
    print("    Signing expanded statement...")
    # Scope: H(platform || metadata || content || pow nonce || pow difficulty)
    full_statement = f"{platform_id}|{post_metadata}|{post_content}|{nonce}|{difficulty}"
    statement_hash = hash_content(full_statement)
    
    signature = sign_content(user_signing_key, statement_hash)
    print("    Signature generated.\n")

    # 6. Platform Verification & Logging
    print("[3] Platform receiving post...")
    
    # Verify PoW
    if not verify_pow(content_hash, context_str, nonce, difficulty=difficulty):
        print("    [ERROR] PoW verification failed!")
        return
    print("    PoW verified.")

    # Verify Signature
    if not verify_signature(user_verify_key, statement_hash, signature):
        print("    [ERROR] Signature verification failed!")
        return
    print("    Signature verified.")

    # Add to Merkle Tree
    print("    Adding to Merkle Log...")
    merkle_tree = MerkleTree()
    # Add some dummy posts first to make the tree interesting
    merkle_tree.add_leaf(hash_content("dummy_post_1"))
    merkle_tree.add_leaf(hash_content("dummy_post_2"))
    
    # Add our user's post
    merkle_tree.add_leaf(content_hash)
    
    root = merkle_tree.get_root() # Returns hex string
    print(f"    New Merkle Root: {root}")
    
    # Platform signs the root (Sign the bytes of root)
    root_bytes = merkle_tree.get_root_bytes()
    
    # Platform signature logic hasn't changed per se, just needs to handle correct types
    platform_signature = sign_content(platform_signing_key, root_bytes)
    print("    Platform signed the new root.\n")

    # 7. Reader Verification
    print("[4] Reader verifying post...")
    
    # Get proof for our post (index 2)
    proof = merkle_tree.get_proof(2)
    
    # Display proof (convert to hex for print)
    proof_display = [(d, h.hex()) for d, h in proof]
    print(f"    Merkle Proof obtained: {proof_display}")

    # Verify inclusion
    is_included = MerkleTree.verify_proof(content_hash, proof, root)
    if is_included:
        print("    [SUCCESS] Post inclusion verified in Merkle Tree.")
    else:
        print("    [ERROR] Post inclusion verification failed.")

    # Verify Platform Signature
    if verify_signature(platform_verify_key, root_bytes, platform_signature):
        print("    [SUCCESS] Platform signature on root verified.")
    else:
        print("    [ERROR] Platform signature verification failed.")

    # Verify User Signature
    if verify_signature(user_verify_key, statement_hash, signature):
         print("    [SUCCESS] User signature on post verified.")
    else:
         print("    [ERROR] User signature verification failed.")

    print("\n=== Simulation Complete ===")

if __name__ == "__main__":
    main()
