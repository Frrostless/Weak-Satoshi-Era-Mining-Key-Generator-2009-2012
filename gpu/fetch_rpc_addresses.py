"""
fetch_rpc_addresses.py
Fetch P2PKH hashes from Bitcoin Core RPC (2009 blocks).
Handles both P2PK (raw pubkey) and P2PKH (address) outputs.
"""
import hashlib
import json
import sys

try:
    import requests
except ImportError:
    import subprocess
    subprocess.run([sys.executable, '-m', 'pip', 'install', 'requests'], check=True)
    import requests

RPC_URL = "http://192.168.10.103:8332"
RPC_USER = "lime"
RPC_PASS = "lime9999"

def rpc(method, params=None):
    payload = {"jsonrpc": "2.0", "id": "fetch", "method": method, "params": params or []}
    resp = requests.post(RPC_URL, json=payload, auth=(RPC_USER, RPC_PASS), timeout=30)
    data = resp.json()
    if "error" in data and data["error"]:
        raise Exception(f"RPC error: {data['error']}")
    return data["result"]

def hash160(data):
    """RIPEMD160(SHA256(data))"""
    return hashlib.new('ripemd160', hashlib.sha256(data).digest()).digest()

def pubkey_to_h160(pubkey_hex):
    """Convert hex public key to hash160"""
    pubkey = bytes.fromhex(pubkey_hex)
    return hash160(pubkey)

def b58decode(s):
    a = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
    n = 0
    for c in s:
        n = n * 58 + a.index(c)
    return n.to_bytes(25, 'big')

def addr_to_h160(addr):
    raw = b58decode(addr)
    return raw[1:21]

def fetch_blocks(start, end, output_file):
    all_hashes = set()
    
    for height in range(start, end + 1):
        try:
            block_hash = rpc("getblockhash", [height])
            block = rpc("getblock", [block_hash, 2])
            
            for tx in block.get("tx", []):
                for vout in tx.get("vout", []):
                    script = vout.get("scriptPubKey", {})
                    script_type = script.get("type", "")
                    
                    if script_type == "pubkeyhash":
                        # P2PKH: has addresses field
                        for addr in script.get("addresses", []):
                            if addr.startswith("1"):
                                try:
                                    h = addr_to_h160(addr)
                                    all_hashes.add(h.hex())
                                except:
                                    pass
                    
                    elif script_type == "pubkey":
                        # P2PK: extract public key from asm
                        asm = script.get("asm", "")
                        parts = asm.split()
                        if len(parts) >= 2 and parts[1] == "OP_CHECKSIG":
                            pubkey_hex = parts[0]
                            try:
                                h = pubkey_to_h160(pubkey_hex)
                                all_hashes.add(h.hex())
                            except:
                                pass
            
            if height % 1000 == 0:
                print(f"  Block {height}: {len(all_hashes)} unique hashes")
            
        except Exception as e:
            print(f"  Block {height}: {e}")
    
    # Sort and write
    hashes = sorted([bytes.fromhex(h) for h in all_hashes])
    with open(output_file, 'wb') as f:
        for h in hashes:
            f.write(h)
    
    print(f"\nWrote {len(hashes)} hashes to {output_file}")
    return len(hashes)

def main():
    print("Connecting to Bitcoin Core RPC...")
    try:
        info = rpc("getblockchaininfo")
        print(f"  Chain: {info['chain']}")
        print(f"  Blocks: {info['blocks']}")
    except Exception as e:
        print(f"  Connection failed: {e}")
        return
    
    print()
    print("Fetching 2009 addresses (blocks 0-32000)...")
    count = fetch_blocks(0, 32000, "addresses_2009.bin")
    print(f"\nRun: weak_scanner_cuda.exe addresses_2009.bin")

if __name__ == '__main__':
    main()
