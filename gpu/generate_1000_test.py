"""
generate_1000_test.py
Generate 1000 test addresses using the same PRNG as the scanner.
These are GUARANTEED findable.
"""
import hashlib
import struct
import ecdsa

def b58check(version, payload):
    data = bytes([version]) + payload
    checksum = hashlib.sha256(hashlib.sha256(data).digest()).digest()[:4]
    full = data + checksum
    alphabet = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
    n = int.from_bytes(full, 'big')
    result = ''
    while n > 0:
        n, r = divmod(n, 58)
        result = alphabet[r] + result
    for byte in full:
        if byte == 0:
            result = '1' + result
        else:
            break
    return result

class SSLeayPRNG:
    def __init__(self):
        self.state = bytearray(1043)
        self.md = bytearray(20)
        self.md_count = [0, 0]
        self.state_num = 0
        self.state_index = 0
    
    def seed(self, buf):
        num = len(buf)
        if num <= 0: return
        st = self.state_index
        mc = [self.md_count[0], self.md_count[1]]
        lm = bytearray(self.md)
        self.state_index += num
        if self.state_index >= 1023:
            self.state_index %= 1023
            self.state_num = 1023
        elif self.state_num < 1023:
            if self.state_index > self.state_num:
                self.state_num = self.state_index
        self.md_count[1] += (num // 20) + (1 if num % 20 > 0 else 0)
        for i in range(0, num, 20):
            j = min(num - i, 20)
            hi = bytearray(lm)
            k2 = (st + j) - 1023
            if k2 > 0:
                hi += self.state[st:st+j-k2] + self.state[0:k2]
            else:
                hi += self.state[st:st+j]
            hi += buf[i:i+j]
            hi += struct.pack('<ii', mc[0], mc[1])
            lm = hashlib.sha1(hi).digest()
            mc[1] += 1
            for k in range(j):
                self.state[st] ^= lm[k]
                st += 1
                if st >= 1023: st = 0
        for k in range(20):
            self.md[k] ^= lm[k]
    
    def bytes(self, num):
        result = bytearray()
        nc = (1 + (num - 1) // 10) * 10
        st = self.state_index
        sn = self.state_num if self.state_num > 0 else 1023
        mc = [self.md_count[0], self.md_count[1]]
        lm = bytearray(self.md)
        self.state_index += nc
        if self.state_index > sn:
            self.state_index %= sn
        self.md_count[0] += 1
        while num > 0:
            j = min(num, 10)
            num -= j
            hi = bytearray(lm) + struct.pack('<ii', mc[0], mc[1])
            k2 = (st + 10) - sn
            if k2 > 0:
                hi += self.state[st:st+10-k2] + self.state[0:k2]
            else:
                hi += self.state[st:st+10]
            lm = hashlib.sha1(hi).digest()
            for i in range(10):
                self.state[st] ^= lm[i]
                st += 1
                if st >= sn: st = 0
                if i < j:
                    result.append(lm[i + 10])
        fi = struct.pack('<ii', mc[0], mc[1]) + lm + self.md
        self.md = hashlib.sha1(fi).digest()
        return bytes(result)

def privkey_to_h160(privkey_bytes, compressed=False):
    sk = ecdsa.SigningKey.from_string(privkey_bytes, curve=ecdsa.SECP256k1)
    vk = sk.get_verifying_key()
    if compressed:
        pub_x = vk.to_string()[:32]
        pub_y = vk.to_string()[32:]
        prefix = b'\x02' if pub_y[-1] % 2 == 0 else b'\x03'
        pub = prefix + pub_x
    else:
        pub = b'\x04' + vk.to_string()
    sha = hashlib.sha256(pub).digest()
    return hashlib.new('ripemd160', sha).digest()

def generate_seed(ts_offset, counter):
    START_TIMESTAMP = 1230768000
    timestamp = START_TIMESTAMP + ts_offset
    tick = (timestamp * 1000 + counter) & 0xFFFFFFFF
    return struct.pack('<Q', timestamp) + struct.pack('<I', tick) + struct.pack('<I', 1234) + struct.pack('<I', 5678)

def main():
    print("Generating 1000 test addresses...")
    
    hashes = []
    privkeys = {}
    
    # Generate for various ts_offset and counter values
    test_cases = []
    for ts in range(0, 1000, 1):  # ts_offset 0-999
        for c in [0, 1, 2]:  # counter 0, 1, 2
            test_cases.append((ts, c))
    
    for ts_offset, counter in test_cases[:1000]:
        seed = generate_seed(ts_offset, counter)
        rng = SSLeayPRNG()
        rng.seed(seed)
        privkey = rng.bytes(32)
        
        # Both compressed and uncompressed
        h160_unc = privkey_to_h160(privkey, False)
        h160_cmp = privkey_to_h160(privkey, True)
        
        hashes.append(h160_unc)
        hashes.append(h160_cmp)
        privkeys[h160_unc.hex()] = (privkey.hex(), ts_offset, counter, 'unc')
        privkeys[h160_cmp.hex()] = (privkey.hex(), ts_offset, counter, 'cmp')
    
    hashes.sort()
    
    with open('test_1000.bin', 'wb') as f:
        for h in hashes:
            f.write(h)
    
    print(f"Wrote {len(hashes)} hashes to test_1000.bin")
    print(f"({len(test_cases)} seeds x 2 (uncompressed+compressed) = {len(hashes)} hashes)")
    print(f"\nRun: weak_scanner_cuda.exe test_1000.bin")
    print(f"Expected: {len(test_cases)} FOUND")

if __name__ == '__main__':
    main()
