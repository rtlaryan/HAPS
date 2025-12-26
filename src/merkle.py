
import hashlib

def hash_leaf(data):
    """
    Hashes a leaf node using domain separation (0x00).
    H(0x00 || data)
    """
    if isinstance(data, str):
        data = data.encode('utf-8')
    return hashlib.sha256(b'\x00' + data).digest()

def hash_node(left, right):
    """
    Hashes a branch node using domain separation (0x01).
    H(0x01 || left || right)
    """
    return hashlib.sha256(b'\x01' + left + right).digest()

class MerkleTree:
    def __init__(self):
        self.leaves = []
        self.tree = []

    def add_leaf(self, data):
        """Adds a new leaf (post content) to the tree."""
        if isinstance(data, str):
            data = data.encode('utf-8')
        
        leaf_hash = hash_leaf(data)
        self.leaves.append(leaf_hash)
        self.recalculate_tree()

    def recalculate_tree(self):
        """Recalculates the Merkle Root."""
        if not self.leaves:
            self.tree = []
            return

        current_level = self.leaves
        self.tree = [current_level]

        while len(current_level) > 1:
            next_level = []
            for i in range(0, len(current_level), 2):
                left = current_level[i]
                if i + 1 < len(current_level):
                    right = current_level[i+1]
                else:
                    # Duplicate last element if odd number
                    right = left 
                
                combined_hash = hash_node(left, right)
                next_level.append(combined_hash)
            
            current_level = next_level
            self.tree.append(current_level)

    def get_root(self):
        """Returns the Merkle Root (hex string for display)."""
        if not self.tree:
            return None
        return self.tree[-1][0].hex()
    
    def get_root_bytes(self):
        """Returns the Merkle Root (bytes)."""
        if not self.tree:
            return None
        return self.tree[-1][0]

    def get_proof(self, index):
        """Generates a Merkle Proof for a given leaf index."""
        if not self.tree:
            return None
        
        proof = []
        proof = []
        # Traverse up logic similar to recalculate_tree
        # Indices change at each level: index //= 2
        
        curr_index = index
        for level in self.tree[:-1]: # Exclude root level
            if curr_index % 2 == 0: # We are left child, need right sibling
                if curr_index + 1 < len(level):
                    sibling = level[curr_index+1]
                    proof.append(('right', sibling))
                else:
                    # Sibling is self (duplicate)
                    sibling = level[curr_index]
                    proof.append(('right', sibling))
            else: # We are right child, need left sibling
                sibling = level[curr_index-1]
                proof.append(('left', sibling))
            
            curr_index //= 2
            
        return proof

    @staticmethod
    def verify_proof(leaf_data, proof, root_hex):
        """Verifies a Merkle Proof."""
        if isinstance(leaf_data, str):
            leaf_data = leaf_data.encode('utf-8')
            
        current_hash = hash_leaf(leaf_data)
        
        for direction, sibling_hash in proof:
            if direction == 'right':
                current_hash = hash_node(current_hash, sibling_hash)
            else:
                current_hash = hash_node(sibling_hash, current_hash)
        
        return current_hash.hex() == root_hex
