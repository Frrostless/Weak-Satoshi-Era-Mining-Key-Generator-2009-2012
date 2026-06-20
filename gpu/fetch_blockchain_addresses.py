"""
fetch_blockchain_addresses.py
Fetch ALL P2PKH addresses from 2009-2012 blocks via blockchain.info API.
These are the most likely candidates for weak-entropy generation.
"""
import hashlib
import json
import time
import sys

try:
    import requests
except ImportError:
    import subprocess
    subprocess.run([sys.executable, '-m', 'pip', 'install', 'requests'], check=True)
    import requests

def b58decode(s):
    a = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
    n = 0
    for c in s:
        n = n * 58 + a.index(c)
    return n.to_bytes(25, 'big')

def addr_to_h160(addr):
    raw = b58decode(addr)
    return raw[1:21]

def fetch_blocks(start_block, end_block, output_file):
    """Fetch addresses from blocks using blockchain.info API"""
    all_hashes = set()
    
    for block_num in range(start_block, end_block + 1):
        try:
            # Get block hash
            url = f"https://blockchain.info/block-height/{block_num}?format=json"
            resp = requests.get(url, timeout=10)
            if resp.status_code != 200:
                print(f"  Block {block_num}: HTTP {resp.status_code}")
                continue
            
            data = resp.json()
            block_time = data.get('time', 0)
            
            # Extract addresses from transactions
            for tx in data.get('tx', []):
                for out in tx.get('out', []):
                    addr = out.get('addr', '')
                    if addr and addr.startswith('1'):
                        try:
                            h = addr_to_h160(addr)
                            all_hashes.add(h.hex())
                        except:
                            pass
            
            if block_num % 1000 == 0:
                print(f"  Block {block_num}: {len(all_hashes)} unique addresses")
            
            # Rate limit
            time.sleep(0.5)
            
        except Exception as e:
            print(f"  Block {block_num}: {e}")
            time.sleep(1)
    
    # Sort and write
    hashes = sorted([bytes.fromhex(h) for h in all_hashes])
    with open(output_file, 'wb') as f:
        for h in hashes:
            f.write(h)
    
    print(f"\nWrote {len(hashes)} addresses to {output_file}")
    return len(hashes)

def main():
    # 2009-2012: blocks 0 to ~200000
    # Bitcoin started Jan 3, 2009
    # Block 0 = 2009-01-03
    # Block ~50000 = 2010-01-01
    # Block ~100000 = 2010-07-01
    # Block ~150000 = 2011-01-01
    # Block ~200000 = 2012-01-01
    
    print("Fetching early Bitcoin addresses (2009-2012)...")
    print("This will take a while due to API rate limits.")
    print()
    
    # Start with first 1000 blocks (2009)
    count = fetch_blocks(0, 1000, "early_addresses_2009.bin")
    print(f"\nTotal: {count} addresses from 2009")
    print(f"Run: weak_scanner_cuda.exe early_addresses_2009.bin")

if __name__ == '__main__':
    main()
