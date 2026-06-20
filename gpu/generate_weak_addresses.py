"""
generate_weak_addresses.py
Generate Bitcoin addresses using the same SSLeay PRNG as the scanner.
These addresses are GUARANTEED to be findable by the scanner.
"""
import hashlib
import struct

# SSLeay PRNG constants
STATE_SIZE = 1023
MD_DIGEST_LENGTH = 20

class SSLeayPRNG:
    def __init__(self):
        self.state = bytearray(STATE_SIZE + MD_DIGEST_LENGTH)
        self.md = bytearray(MD_DIGEST_LENGTH)
        self.md_count = [0, 0]  # int32
        self.state_num = 0
        self.state_index = 0
    
    def seed(self, buf):
        """RAND_seed - XOR input into state"""
        num = len(buf)
        if num <= 0:
            return
        
        st_idx = self.state_index
        md_c = [self.md_count[0], self.md_count[1]]
        local_md = bytearray(self.md)
        
        self.state_index += num
        if self.state_index >= STATE_SIZE:
            self.state_index %= STATE_SIZE
            self.state_num = STATE_SIZE
        elif self.state_num < STATE_SIZE:
            if self.state_index > self.state_num:
                self.state_num = self.state_index
        
        self.md_count[1] += (num // MD_DIGEST_LENGTH) + (1 if num % MD_DIGEST_LENGTH > 0 else 0)
        
        for i in range(0, num, MD_DIGEST_LENGTH):
            j = min(num - i, MD_DIGEST_LENGTH)
            
            # Build hash input: local_md + state[st_idx:st_idx+j] + buf[i:i+j] + md_c
            hash_input = bytearray(local_md)
            
            k = (st_idx + j) - STATE_SIZE
            if k > 0:
                hash_input += self.state[st_idx:st_idx+j-k]
                hash_input += self.state[0:k]
            else:
                hash_input += self.state[st_idx:st_idx+j]
            
            hash_input += buf[i:i+j]
            hash_input += struct.pack('<ii', md_c[0], md_c[1])
            
            local_md = hashlib.sha1(hash_input).digest()
            md_c[1] += 1
            
            for k2 in range(j):
                self.state[st_idx] ^= local_md[k2]
                st_idx += 1
                if st_idx >= STATE_SIZE:
                    st_idx = 0
        
        for k in range(MD_DIGEST_LENGTH):
            self.md[k] ^= local_md[k]
    
    def bytes(self, num):
        """RAND_bytes - generate random bytes (PURIFY mode)"""
        result = bytearray()
        num_ceil = (1 + (num - 1) // 10) * 10
        
        st_idx = self.state_index
        st_num = self.state_num if self.state_num > 0 else STATE_SIZE
        
        md_c = [self.md_count[0], self.md_count[1]]
        local_md = bytearray(self.md)
        
        self.state_index += num_ceil
        if self.state_index > st_num:
            self.state_index %= st_num
        self.md_count[0] += 1
        
        while num > 0:
            j = min(num, 10)
            num -= j
            
            # PURIFY mode: don't hash buf
            hash_input = bytearray(local_md)
            hash_input += struct.pack('<ii', md_c[0], md_c[1])
            
            k = (st_idx + 10) - st_num
            if k > 0:
                hash_input += self.state[st_idx:st_idx+10-k]
                hash_input += self.state[0:k]
            else:
                hash_input += self.state[st_idx:st_idx+10]
            
            local_md = hashlib.sha1(hash_input).digest()
            
            for i in range(10):
                self.state[st_idx] ^= local_md[i]
                st_idx += 1
                if st_idx >= st_num:
                    st_idx = 0
                if i < j:
                    result.append(local_md[i + 10])
        
        # Final hash
        final_input = struct.pack('<ii', md_c[0], md_c[1]) + local_md + self.md
        self.md = hashlib.sha1(final_input).digest()
        
        return bytes(result)

def privkey_to_address(privkey_bytes):
    """Convert 32-byte private key to Bitcoin address"""
    import ecdsa
    
    # secp256k1
    sk = ecdsa.SigningKey.from_string(privkey_bytes, curve=ecdsa.SECP256k1)
    vk = sk.get_verifying_key()
    
    # Uncompressed public key
    pub_uncomp = b'\x04' + vk.to_string()
    
    # Compressed public key
    x = int.from_bytes(privkey_bytes, 'big')
    pub_x = vk.to_string()[:32]
    pub_y = vk.to_string()[32:]
    if pub_y[-1] % 2 == 0:
        pub_comp = b'\x02' + pub_x
    else:
        pub_comp = b'\x03' + pub_x
    
    # Hash160
    def hash160(data):
        return hashlib.new('ripemd160', hashlib.sha256(data).digest()).digest()
    
    h160_unc = hash160(pub_uncomp)
    h160_cmp = hash160(pub_comp)
    
    # Base58Check
    def b58check(version, payload):
        data = bytes([version]) + payload
        checksum = hashlib.sha256(hashlib.sha256(data).digest()).digest()[:4]
        return base58_encode(data + checksum)
    
    def base58_encode(data):
        alphabet = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
        n = int.from_bytes(data, 'big')
        result = ''
        while n > 0:
            n, r = divmod(n, 58)
            result = alphabet[r] + result
        for byte in data:
            if byte == 0:
                result = '1' + result
            else:
                break
        return result
    
    addr_unc = b58check(0x00, h160_unc)
    addr_cmp = b58check(0x00, h160_cmp)
    
    return addr_unc, addr_cmp, h160_unc, h160_cmp

def generate_seed(ts_offset, counter):
    """Generate the 20-byte seed for given ts_offset and counter"""
    START_TIMESTAMP = 1230768000
    timestamp = START_TIMESTAMP + ts_offset
    tick = (timestamp * 1000 + counter) & 0xFFFFFFFF
    pid = 1234
    tid = 5678
    
    seed = struct.pack('<Q', timestamp) + struct.pack('<I', tick) + struct.pack('<I', pid) + struct.pack('<I', tid)
    return seed

def main():
    try:
        import ecdsa
    except ImportError:
        print("Installing ecdsa library...")
        import subprocess
        subprocess.run(['pip', 'install', 'ecdsa'], check=True)
        import ecdsa
    
    print("Generating weak-entropy Bitcoin addresses...")
    print("=" * 60)
    
    # Generate addresses for various seeds
    test_cases = [
        (0, 0, "ts=0, counter=0"),
        (100, 42, "ts=100, counter=42"),
        (1000, 0, "ts=1000, counter=0"),
        (10000, 100, "ts=10000, counter=100"),
        (100000, 500, "ts=100000, counter=500"),
    ]
    
    all_hashes = []
    
    for ts_offset, counter, desc in test_cases:
        seed = generate_seed(ts_offset, counter)
        
        rng = SSLeayPRNG()
        rng.seed(seed)
        privkey = rng.bytes(32)
        
        addr_unc, addr_cmp, h160_unc, h160_cmp = privkey_to_address(privkey)
        
        print(f"\nSeed: {desc}")
        print(f"  Private key: {privkey.hex()}")
        print(f"  Uncompressed: {addr_unc}")
        print(f"  Compressed:   {addr_cmp}")
        
        all_hashes.append(h160_unc)
        all_hashes.append(h160_cmp)
    
    # Sort and write to .bin
    all_hashes.sort()
    
    output_file = 'weak_test_addresses.bin'
    with open(output_file, 'wb') as f:
        for h in all_hashes:
            f.write(h)
    
    print(f"\n{'=' * 60}")
    print(f"Wrote {len(all_hashes)} hashes to {output_file}")
    print(f"These addresses are GUARANTEED findable by the scanner.")
    print(f"\nRun: weak_scanner_cuda.exe {output_file}")

if __name__ == '__main__':
    main()
