"""
fetch_2012.py
Fetch 2012 Bitcoin addresses (blocks 150000-200000) via RPC.
"""
import hashlib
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
    payload = {"jsonrpc": "2.0", "id": "f", "method": method, "params": params or []}
    resp = requests.post(RPC_URL, json=payload, auth=(RPC_USER, RPC_PASS), timeout=30)
    return resp.json()["result"]

def hash160(data):
    return hashlib.new("ripemd160", hashlib.sha256(data).digest()).digest()

def b58decode(s):
    a = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    n = 0
    for c in s: n = n * 58 + a.index(c)
    return n.to_bytes(25, "big")

all_hashes = set()

print("Fetching 2012 blocks (150000-200000)...")
for height in range(150000, 200001):
    try:
        block_hash = rpc("getblockhash", [height])
        block = rpc("getblock", [block_hash, 2])
        for tx in block["tx"]:
            for vout in tx["vout"]:
                script = vout["scriptPubKey"]
                if script["type"] == "pubkeyhash":
                    for addr in script.get("addresses", []):
                        if addr.startswith("1"):
                            try:
                                raw = b58decode(addr)
                                all_hashes.add(raw[1:21].hex())
                            except: pass
                elif script["type"] == "pubkey":
                    asm = script.get("asm", "")
                    parts = asm.split()
                    if len(parts) >= 2 and parts[1] == "OP_CHECKSIG":
                        try:
                            all_hashes.add(hash160(bytes.fromhex(parts[0])).hex())
                        except: pass
        if height % 5000 == 0:
            print(f"  Block {height}: {len(all_hashes)} unique hashes")
    except Exception as e:
        print(f"  Block {height}: {e}")

hashes = sorted([bytes.fromhex(h) for h in all_hashes])
with open("addresses_2012.bin", "wb") as f:
    for h in hashes: f.write(h)
print(f"\nWrote {len(hashes)} hashes to addresses_2012.bin")
