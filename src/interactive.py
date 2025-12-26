
import sys
import os
import time
import json

# Add local libs to path
sys.path.append(os.path.join(os.getcwd(), '.gemini_libs'))

from crypto import generate_keypair, hash_content, sign_content, verify_signature, solve_pow, verify_pow
from merkle import MerkleTree

class Platform:
    def __init__(self, platform_id="HAPS_v1"):
        self.platform_id = platform_id
        self.merkle_tree = MerkleTree()
        self.entries = {} # hash -> entry data
        self.flags = {}   # target_hash -> list of flag entries
        self.users = {}   # username -> verify_key_hex
        self.signing_key, self.verify_key = generate_keypair()

    def register_user(self, username, verify_key):
        """Registers a user's public key."""
        # In a real system, this would need verification.
        # Here we just store it.
        vk_hex = verify_key.to_string().hex()
        self.users[username] = vk_hex
        return True

    def _extract_username(self, metadata):
        """Helper to extract username from metadata string."""
        try:
            if "username=" in metadata:
                return metadata.split("username=")[1].split("|")[0]
        except:
            pass
        return None

    def add_entry(self, entry):
        """
        Verifies and adds an entry (Post or Flag) to the platform.
        """
        content_hash = entry['hash']
        metadata = entry['metadata']
        nonce = entry['pow_nonce']
        difficulty = entry['pow_difficulty']
        signature = entry['signature']
        user_vk = entry['verify_key']
        
        # 0. Registry Verification
        # Extract username from metadata to check against registry
        username = self._extract_username(metadata)
        if username:
            if username not in self.users:
                print(f"  [Platform] Error: User '{username}' not registered.")
                return False
            registered_vk_hex = self.users[username]
            if user_vk.to_string().hex() != registered_vk_hex:
                 print(f"  [Platform] Error: Key mismatch for user '{username}'.")
                 return False
        else:
            print("  [Platform] Warning: No username in metadata, skipping registry check.")

        # 1. Verify PoW with Context
        # Context: platform_id || user_public_key || epoch
        # For this POC, we'll use platform_id + user_vk_hex + metadata (which contains timestamp) as context
        context_str = f"{self.platform_id}{user_vk.to_string().hex()}{metadata}"
        
        if not verify_pow(content_hash, context_str, nonce, difficulty):
            print("  [Platform] Error: Invalid Proof of Work.")
            return False

        # 2. Verify Signature on Expanded Scope
        # Scope: H(platform || metadata || content || pow nonce || pow difficulty)
        full_statement = f"{self.platform_id}|{metadata}|{entry['content']}|{nonce}|{difficulty}"
        statement_hash = hash_content(full_statement)
        
        if not verify_signature(user_vk, statement_hash, signature):
             print(f"  [Platform] Error: Invalid Signature.")
             return False

        # 3. Add to Log
        # Store the content hash in the Merkle tree
        self.merkle_tree.add_leaf(content_hash)
        
        self.entries[content_hash.hex()] = entry
        
        # 4. Handle Flags
        if entry['type'] == 'FLAG':
            target = entry['target_hash']
            if target not in self.flags:
                self.flags[target] = []
            self.flags[target].append(entry)
            print(f"  [Platform] Flag accepted for post {target[:8]}...")

        print(f"  [Platform] Entry accepted. New Root: {self.merkle_tree.get_root()[:16]}...")
        return True

    def get_posts(self):
        """Returns a list of posts with their flag status."""
        posts = []
        for h_hex, entry in self.entries.items():
            if entry['type'] == 'POST':
                is_hidden = h_hex in self.flags and len(self.flags[h_hex]) > 0
                posts.append({
                    'data': entry,
                    'hidden': is_hidden,
                    'flag_count': len(self.flags.get(h_hex, []))
                })
        return posts

    def get_users(self):
        return self.users

def create_entry(user_sk, user_vk, type, content, metadata, difficulty=4, target_hash=None, verbose=False, platform_id="HAPS_v1"):
    """Helper to create a signed, PoW-verified entry."""
    
    if verbose:
        print(f"\n[Step 1] Preparing Content...")
        print(f"  Platform: {platform_id}")
        print(f"  Type: {type}")
        print(f"  Content: {content}")
        print(f"  Metadata: {metadata}")

    # Construct full content string for hashing (Primary Content Hash)
    if type == 'POST':
        full_content = f"{content}|{metadata}"
    elif type == 'FLAG':
        full_content = f"FLAG:{target_hash}|{metadata}"
    
    # 1. Hash Content
    content_hash = hash_content(full_content)
    
    if verbose:
        print(f"\n[Step 2] Hashing...")
        print(f"  Full Content String: {full_content}")
        print(f"  SHA-256 Hash (Hex): {content_hash.hex()}")
    
    # 2. PoW with Context
    # Context: platform_id || user_public_key || epoch (in metadata)
    context_str = f"{platform_id}{user_vk.to_string().hex()}{metadata}"
    
    if verbose:
        print(f"\n[Step 3] Solving Proof of Work...")
        print(f"  Difficulty: {difficulty}")
        print(f"  Context: {context_str}")
    
    start_t = time.time()
    nonce, pow_hash = solve_pow(content_hash, context_str, difficulty)
    
    if verbose:
        print(f"  PoW Solved!")
        print(f"  Time: {time.time()-start_t:.4f}s")
        print(f"  Nonce: {nonce}")
        print(f"  Result Hash: {pow_hash}")
    
    # 3. Sign Expanded Statement
    # Sign H(platform || metadata || content || pow nonce || pow difficulty)
    full_statement = f"{platform_id}|{metadata}|{content}|{nonce}|{difficulty}"
    statement_hash = hash_content(full_statement)
    
    if verbose:
        print(f"\n[Step 4] Signing Expanded Statement...")
        print(f"  Statement: {full_statement}")
        print(f"  Signing Key: {user_sk.to_string().hex()[:16]}...")
    
    signature = sign_content(user_sk, statement_hash)
    
    if verbose:
        print(f"  Signature: {signature.hex()[:16]}...")

    return {
        'type': type,
        'content': content,
        'metadata': metadata,
        'target_hash': target_hash,
        'hash': content_hash,
        'pow_nonce': nonce,
        'pow_difficulty': difficulty,
        'signature': signature,
        'verify_key': user_vk
    }

def main():
    platform = Platform()
    
    # Global Settings
    global_difficulty = 4
    
    # Current Session
    current_user_sk = None
    current_user_vk = None
    current_username = None

    # --- Initialization: Stock Posts ---
    print("Initializing Platform with Stock Posts...")
    stock_users = [("Alice", "Hello World!"), ("Bob", "Is this thing on?"), ("Charlie", "I love crypto!")]
    for name, msg in stock_users:
        sk, vk = generate_keypair()
        platform.register_user(name, vk)
        entry = create_entry(sk, vk, 'POST', msg, f"ts={int(time.time())}|username={name}", difficulty=global_difficulty)
        platform.add_entry(entry)
    print("Initialization Complete.\n")

    # Default User
    print("Creating default user 'Guest'...")
    current_username = "Guest"
    current_user_sk, current_user_vk = generate_keypair()
    platform.register_user(current_username, current_user_vk)
    
    print(f"Welcome to HWEB Interactive CLI")
    print(f"Logged in as: {current_username}")

    while True:
        print(f"\n--- Menu (User: {current_username}, Difficulty: {global_difficulty}) ---")
        print("1. Create/Switch Identity")
        print("2. View Posts")
        print("3. Create Post")
        print("4. Flag Post")
        print("5. User Directory")
        print("6. Settings (PoW Difficulty)")
        print("7. Exit")
        
        choice = input("Select option: ")
        
        if choice == '1':
            new_username = input("Enter new username: ")
            if not new_username:
                print("Invalid username.")
                continue
            
            print(f"\nGenerating keys for {new_username}...")
            sk, vk = generate_keypair()
            print(f"  Private Key: {sk.to_string().hex()}")
            print(f"  Public Key:  {vk.to_string().hex()}")
            
            current_user_sk = sk
            current_user_vk = vk
            current_username = new_username
            platform.register_user(current_username, current_user_vk)
            print(f"Switched to user: {current_username}")
            
        elif choice == '2':
            posts = platform.get_posts()
            if not posts:
                print("No posts available.")
            else:
                print("\n--- Feed ---")
                for i, p in enumerate(posts):
                    status = "[HIDDEN - FLAGGED AS AI]" if p['hidden'] else ""
                    content = p['data']['content'] if not p['hidden'] else "Content Hidden"
                    
                    # Extract username from metadata if present
                    meta = p['data']['metadata']
                    user_str = "Unknown"
                    if "username=" in meta:
                        try:
                            user_str = meta.split("username=")[1].split("|")[0]
                        except:
                            pass
                            
                    print(f"[{i}] {status}")
                    print(f"    User: {user_str}")
                    print(f"    Hash: {p['data']['hash'][:16]}...")
                    print(f"    Content: {content}")
                    print(f"    Flags: {p['flag_count']}")
                    print("-" * 20)

        elif choice == '3':
            content = input("Enter post content: ")
            entry = create_entry(
                current_user_sk, 
                current_user_vk, 
                'POST', 
                content, 
                f"ts={int(time.time())}|username={current_username}", 
                difficulty=global_difficulty,
                verbose=True
            )
            platform.add_entry(entry)
            
        elif choice == '4':
            posts = platform.get_posts()
            if not posts:
                print("No posts to flag.")
                continue
            
            print("\n--- Select Post to Flag ---")
            for i, p in enumerate(posts):
                # Extract username
                meta = p['data']['metadata']
                user_str = "Unknown"
                if "username=" in meta:
                    try:
                        user_str = meta.split("username=")[1].split("|")[0]
                    except:
                        pass
                
                content_preview = p['data']['content'][:30] + "..." if len(p['data']['content']) > 30 else p['data']['content']
                print(f"[{i}] User: {user_str:<10} | Content: {content_preview}")
            print("-" * 30)

            try:
                idx = int(input("Enter post index to flag: "))
                if 0 <= idx < len(posts):
                    target_post = posts[idx]['data']
                    reason = "AI Generated"
                    
                    print(f"Flagging post {target_post['hash'][:8]}...")
                    
                    entry = create_entry(
                        current_user_sk, 
                        current_user_vk, 
                        'FLAG', 
                        reason, 
                        f"ts={int(time.time())}|username={current_username}", 
                        difficulty=global_difficulty, 
                        target_hash=target_post['hash'],
                        verbose=True
                    )
                    platform.add_entry(entry)
                else:
                    print("Invalid index.")
            except ValueError:
                print("Invalid input.")

        elif choice == '5':
            print("\n--- User Directory ---")
            users = platform.get_users()
            for name, key in users.items():
                print(f"User: {name}")
                print(f"  Public Key: {key}")
                print("-" * 10)

        elif choice == '6':
            try:
                new_diff = int(input(f"Enter new difficulty (current {global_difficulty}): "))
                if new_diff > 0:
                    global_difficulty = new_diff
                    print(f"Difficulty set to {global_difficulty}")
                else:
                    print("Difficulty must be > 0")
            except ValueError:
                print("Invalid input.")

        elif choice == '7':
            break

if __name__ == "__main__":
    main()
