# HAPS (Human-Attested Publishing System)

HAPS is a cryptographic proof-of-concept for a verifiable, human-centric publishing platform. It leverages strong cryptographic primitives to ensure content authenticity, integrity, and non-repudiation while mitigating spam through computational work binding.

## Core Concepts

### 1. Identity & Registry
Users are identified by **Ed25519** public keys. The platform maintains a registry of valid users, ensuring that only registered identities can participate. This prevents key spoofing and establishes a root of trust for user actions.

### 2. Context-Bound Proof of Work (PoW)
To prevent spam and Sybil attacks, every action (Post or Flag) requires a Proof of Work. Unlike generic PoW, HAPS binds the work to the specific context of the action. This means work performed for one platform, user, or time epoch cannot be replayed or reused elsewhere.

### 3. Expanded Signature Scope
Signatures in HAPS cover more than just the content. They sign the entire "statement" including the platform ID, metadata, the content itself, and the PoW parameters. This ensures that an attacker cannot take a valid signature and attach it to a different context or strip the PoW.

### 4. Transparent Log (Merkle Tree)
All accepted entries are appended to a Merkle Tree. The platform periodically signs the Merkle Root, providing a tamper-evident history of all actions. Clients can verify that any specific post is included in the log via Merkle Proofs.

---

## Cryptographic Primitives

### Hashing
**Algorithm**: SHA-256
**Format**: All internal operations use raw bytes.

**Domain Separation**:
To prevent second-preimage attacks, the Merkle Tree uses domain separation prefixes:
- **Leaf Nodes**: `H(0x00 || leaf_data)`
- **Branch Nodes**: `H(0x01 || left_child_hash || right_child_hash)`

### Digital Signatures
**Algorithm**: Ed25519 (EdDSA)
**Usage**:
- **User Actions**: Users sign their posts and flags.
- **Platform Integrity**: The platform signs the Merkle Root.

**Signing Scope**:
Users sign the hash of the following concatenated string (values separated by pipes `|`):
```text
SHA256( platform_id | metadata | content | pow_nonce | pow_difficulty )
```
This binds the signature to the *exact* proof of work and platform context.

### Proof of Work
**Algorithm**: Hashcash-like (SHA-256)
**Context Binding**:
The PoW challenge is unique to the user and session. A valid nonce `N` must satisfy:
```text
SHA256( content_hash || context || N ) < Target
```
Where:
- `content_hash`: SHA-256 of the post content and metadata.
- `context`: `platform_id || user_public_key || metadata` (includes timestamp/epoch).
- `Target`: Determined by the difficulty parameter (number of leading zero bits/chars).

---

## Protocol Flow

1.  **Preparation**:
    - User constructs `content` and `metadata`.
    - User calculates `content_hash = SHA256(content | metadata)`.

2.  **Work**:
    - User fetches current context (`platform_id`, their `public_key`, `timestamp`).
    - User finds a `nonce` that solves the PoW puzzle for this context.

3.  **Authentication**:
    - User constructs the full statement string.
    - User signs the statement hash with their Ed25519 private key.

4.  **Submission**:
    - User submits `{content, metadata, nonce, signature, public_key}` to the platform.

5.  **Verification (Platform)**:
    - **Registry Check**: Is the `public_key` registered for the user claimed in metadata?
    - **PoW Check**: Does `SHA256(content_hash || context || nonce)` meet difficulty?
    - **Signature Check**: Is the Ed25519 signature valid for the full statement?

6.  **Publication**:
    - If valid, the platform adds `content_hash` to the Merkle Tree.
    - Platform updates the Merkle Root and signs it.

---

## Usage

### Prerequisites
- Python 3.8+
- Dependencies: `ecdsa`

### Running the Simulation
The simulation demonstrates the full lifecycle of a post, from creation and PoW solving to platform verification and Merkle inclusion.
```bash
python3 src/main.py
```

### Interactive CLI
The interactive CLI allows you to act as a user (create/flag posts, solve PoW) and see the platform verify your actions in real-time.
```bash
python3 src/interactive.py
```
- **Option 1**: Create or switch identities (keys generated automatically).
- **Option 3**: Create a new signed & PoW-verified post.
- **Option 4**: Flag an existing post (requires solving PoW).
- **Option 6**: Adjust PoW difficulty to see the impact on solving time.
