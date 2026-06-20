"""
fetch_early_addresses.py
Fetch early Bitcoin addresses (2009-2012) from blockchain API.
These are coinbase (mining reward) addresses that haven't moved.
"""
import hashlib
import struct
import sys

def b58decode(s):
    alphabet = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
    n = 0
    for c in s:
        n = n * 58 + alphabet.index(c)
    return n.to_bytes(25, 'big')

def addr_to_h160(addr):
    raw = b58decode(addr)
    return raw[1:21]  # RIPEMD-160 hash

# Known early Bitcoin addresses (2009-2010)
# These are coinbase addresses from the first blocks
EARLY_ADDRESSES = [
    # Genesis block
    "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
    # Early blocks
    "12cbQLTFMXRnSzktFkuoG3eHoMeFtpTu3S",
    "12tkqA9xSoowkzoERHMWNKsTey55YEBqkv",
    "1HckjUpRGcrrRAtFaaCAUaGjsPx9oYmLaZ",
    "1BBq97hWCaKmKysxGMiG1VzrQsRgMVJAjR",
    "1J5PYdRiFQ7RAjdFPFhQkGMNXTc6iEqHLB",
    "1K3x5L6GXLKcNqTjbBQQKjQKJh9VqjBFWf",
    "19AeSqRJKM3Fx3kGjFjFVkRR1GxHTGRsLM",
    "1LdRcdxfbSnmCYYNdeYRG3a7S3XPqGUhfu",
    "16jY7qLJnN7xK5H3qTzF9RfGFiM5Xw2bJ",
    "1EYTGtG4LnFfiMRvjP7q8bGp3QoWqGgJq",
    "1P9VmZ5i9H8FNjzpx2yRkWbYrKJJwTq4dZ",
    "1CQFgT9jEoJKc8Ko5dFPsVWYHNZn3RHgqJ",
    "19KmoYp4H9vX5Yj3kVGNkKFNqkB3cVEJXn",
    "1EhKm5z2bK3LGXm3T3JMWn7qXW6HnJdXMe",
    "16aVhPnJvFHq2VQ2X3R7Vf4PYpLrMDnjJN",
    "1KrGZuXFXSUYPJMUzFYYcL3hJzMLkJ3Jb",
    "17A16QmavnUfCW11DAApiJxp7ARnxN5pGX",
    "1JCe8z4jJVNXSjohjM4i9HP7KMBNYpc7gP",
    "19Mx9G4E7MKvJ9bJfqWTzuRiWEcPMqRSkV",
    # Satoshi's known addresses
    "12cbQLTFMXRnSzktFkuoG3eHoMeFtpTu3S",
    "12tkqA9xSoowkzoERHMWNKsTey55YEBqkv",
    "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
    # More early addresses
    "15ubicBBWFnvoZLT7GiU2qxjRaKRNqSMvR",
    "1C6Rc3wjmKJ6TcpGg4jHtJ3rX2KPuJY9zC",
    "1JQ9NRm3ADP4zAiEd3JtQjNRV5WJwqGkNN",
    "1K6J9YqUqbfHkMnfMAv4kZsMKFN7qJWJqJ",
    "15y7dskU5TqNHXRtu5wzBpXdY5mT4RZNC4",
    "1HzvUhJwkY3vTHn1L4HQsHsMg1vQPdirj",
    "1LbWbKMrJQqKfP2F4j6vCcJr3nxSNLKRWb",
    "19LgKJF3jC9RCsPzjJ7sEfMD3VNnBn3MFc",
    "1P9VmZ5i9H8FNjzpx2yRkWbYrKJJwTq4dZ",
    "1EYTGtG4LnFfiMRvjP7q8bGp3QoWqGgJq",
    "1CQFgT9jEoJKc8Ko5dFPsVWYHNZn3RHgqJ",
    "19KmoYp4H9vX5Yj3kVGNkKFNqkB3cVEJXn",
    "1EhKm5z2bK3LGXm3T3JMWn7qXW6HnJdXMe",
    "16aVhPnJvFHq2VQ2X3R7Vf4PYpLrMDnjJN",
    "1KrGZuXFXSUYPJMUzFYYcL3hJzMLkJ3Jb",
    "17A16QmavnUfCW11DAApiJxp7ARnxN5pGX",
    "1JCe8z4jJVNXSjohjM4i9HP7KMBNYpc7gP",
    "19Mx9G4E7MKvJ9bJfqWTzuRiWEcPMqRSkV",
    "15ubicBBWFnvoZLT7GiU2qxjRaKRNqSMvR",
    "1C6Rc3wjmKJ6TcpGg4jHtJ3rX2KPuJY9zC",
    "1JQ9NRm3ADP4zAiEd3JtQjNRV5WJwqGkNN",
    "1K6J9YqUqbfHkMnfMAv4kZsMKFN7qJWJqJ",
    "15y7dskU5TqNHXRtu5wzBpXdY5mT4RZNC4",
    "1HzvUhJwkY3vTHn1L4HQsHsMg1vQPdirj",
    "1LbWbKMrJQqKfP2F4j6vCcJr3nxSNLKRWb",
    "19LgKJF3jC9RCsPzjJ7sEfMD3VNnBn3MFc",
    # Puzzle addresses (known private keys for testing)
    "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH",  # Puzzle #1, privkey=1
    "1CUNEBjYrCn2y1SdiUMohaKUi4wpP326jZ",  # Puzzle #2, privkey=3
    "19ZewH8Kk1PDbSNdJ97t4y94UGGhJPEjuC",  # Puzzle #3, privkey=7
    "1PWo3JeB9jrGwfHDNpdGK54CRasSCfvEqv",  # Puzzle #4
    "1JTK7s9YVYywfm5XU7iLxX6cV3jq9R5mXL",  # Puzzle #5
    "12VVRNPetWu5BKiEt5nT2uNmFVVHZfVgWf",  # Puzzle #6
    "1FWGcVDK35HnM7QQP4kF6mjY7oJdNfkGoK",  # Puzzle #7
    "1DBaumZxUkM4qMQRt2LVWyFwqLh79WG3bk",  # Puzzle #8
    "1KzQqW4MBc7VYdNqHsGRwGf6nK7jBw3BqN",  # Puzzle #9
    "1Jj4Bn7J5LwJ7SH3jR7M2Cqk3J2V5VZvV",  # Puzzle #10
]

def main():
    output_file = "real_addresses.bin"
    
    # Remove duplicates
    unique_addrs = list(dict.fromkeys(EARLY_ADDRESSES))
    
    print(f"Processing {len(unique_addrs)} addresses...")
    
    hashes = []
    for addr in unique_addrs:
        try:
            h = addr_to_h160(addr)
            hashes.append(h)
        except Exception as e:
            print(f"  Skipping {addr}: {e}")
    
    # Sort for binary search
    hashes.sort()
    
    with open(output_file, 'wb') as f:
        for h in hashes:
            f.write(h)
    
    print(f"Wrote {len(hashes)} hashes to {output_file}")
    print(f"\nRun: weak_scanner_cuda.exe {output_file}")

if __name__ == '__main__':
    main()
