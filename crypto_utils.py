"""
Cryptographic Utilities for Secure UAV Command and Control System
Manual implementation of ElGamal encryption, signatures, and supporting functions
NO HIGH-LEVEL CRYPTO LIBRARIES (OpenSSL, paramiko, etc.) - as per assignment requirements
"""

import hashlib
import hmac
import secrets
import struct
import sys
from typing import Tuple, Optional

# [cite_start]Allowed for Symmetric Encryption (Phase 3) ONLY [cite: 79]
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad

# ==================== MODULAR ARITHMETIC (MANUAL IMPLEMENTATION) ====================

def modular_exponentiation(base: int, exponent: int, modulus: int) -> int:
    """
    Compute (base^exponent) mod modulus efficiently using square-and-multiply
    [cite_start]REQUIRED for the ElGamal protocol logic (Phase 1 & 2). [cite: 92]
    """
    if modulus == 1:
        return 0
    
    result = 1
    base = base % modulus
    
    while exponent > 0:
        if exponent % 2 == 1:
            result = (result * base) % modulus
        exponent = exponent >> 1
        base = (base * base) % modulus
    
    return result


def extended_gcd(a: int, b: int) -> Tuple[int, int, int]:
    """
    Extended Euclidean Algorithm
    Returns (gcd, x, y) such that a*x + b*y = gcd(a, b)
    """
    old_r, r = a, b
    old_s, s = 1, 0
    old_t, t = 0, 1
    
    while r != 0:
        quotient = old_r // r
        old_r, r = r, old_r - quotient * r
        old_s, s = s, old_s - quotient * s
        old_t, t = t, old_t - quotient * t
    
    return old_r, old_s, old_t


def modular_inverse(a: int, m: int) -> int:
    """
    Compute modular multiplicative inverse of a modulo m
    Returns x such that (a * x) mod m = 1
    [cite_start]REQUIRED for ElGamal Decryption and Signing. [cite: 92]
    """
    gcd, x, _ = extended_gcd(a, m)
    if gcd != 1:
        raise ValueError(f"Modular inverse doesn't exist for {a} mod {m}")
    return (x % m + m) % m


# ==================== HIGH-SPEED SAFE PRIME GENERATION ====================

def miller_rabin_fast_check(n: int, k: int = 40) -> bool:
    """
    Optimized Miller-Rabin for PRIME GENERATION ONLY.
    Uses Python's native pow(a, b, m) which is C-optimized.
    This is necessary to make generating 2048-bit primes feasible in Python.
    """
    if n < 2: return False
    if n == 2 or n == 3: return True
    if n % 2 == 0: return False
    
    r, d = 0, n - 1
    while d % 2 == 0:
        r += 1
        d //= 2
    
    for _ in range(k):
        a = secrets.randbelow(n - 4) + 2
        # Native pow is allowed for generation setup, manual func used for protocol
        x = pow(a, d, n) 
        if x == 1 or x == n - 1:
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True

def quick_sieve(n: int) -> bool:
    """
    Check divisibility against small primes.
    (2 and 3 are skipped because the stepping logic handles them).
    """
    small_primes = [5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89, 97, 101]
    for p in small_primes:
        if n % p == 0:
            return False
    return True

def generate_safe_prime(bit_length: int) -> Tuple[int, int, int]:
    """
    High-Performance Safe Prime Generation (p = 2q + 1).
    Uses Incremental Search + Modulo 3 Optimization.
    """
    print(f"[Crypto] Generating {bit_length}-bit Safe Prime...")
    
    # 1. Start with a random candidate for q
    q_candidate = secrets.randbits(bit_length - 1)
    # Ensure q is odd and has correct bit length
    q_candidate |= (1 << (bit_length - 2)) | 1 
    
    # 2. Optimization: Ensure q % 3 == 2
    # If q % 3 == 0, it's divisible by 3.
    # If q % 3 == 1, then p = 2q+1 = 2(1)+1 = 3 (divisible by 3).
    # So we force q % 3 == 2.
    rem = q_candidate % 3
    if rem == 0:
        q_candidate += 2
    elif rem == 1:
        q_candidate += 4 # Adds 4 to get to rem=2 without changing odd parity
        
    # We step by 6 to preserve (q % 2 == 1) and (q % 3 == 2) properties
    step = 6 
    attempts = 0
    
    while True:
        attempts += 1
        print(f"[Crypto] Checked {attempts} candidates...", end='\r', flush=True)

        # 3. Sieve q (Check small primes)
        if not quick_sieve(q_candidate):
            q_candidate += step
            continue

        # 4. Sieve p (p = 2q + 1)
        p_candidate = 2 * q_candidate + 1
        if not quick_sieve(p_candidate):
            q_candidate += step
            continue
            
        # 5. Fast Base-2 Check for q (Filters 99.9% of composites)
        if not miller_rabin_base_2_fast(q_candidate):
            q_candidate += step
            continue

        # 6. Fast Base-2 Check for p
        if not miller_rabin_base_2_fast(p_candidate):
            q_candidate += step
            continue

        # 7. Full Rigorous Check (Slowest part, only run if everything else passes)
        # We check q first as it is smaller
        if miller_rabin_fast_check(q_candidate, k=40):
            if miller_rabin_fast_check(p_candidate, k=40):
                print(f"\n[Crypto] Safe Prime Found after {attempts} checks!")
                g = find_primitive_root_safe_prime(p_candidate, q_candidate)
                return p_candidate, q_candidate, g
            
        q_candidate += step

def miller_rabin_base_2_fast(n: int) -> bool:
    """Single round Miller-Rabin with base=2 using native pow()"""
    d = n - 1
    r = 0
    while d % 2 == 0: d //= 2; r += 1
    
    x = pow(2, d, n)
    if x == 1 or x == n - 1:
        return True
    for _ in range(r - 1):
        x = pow(x, 2, n)
        if x == n - 1:
            return True
    return False

def find_primitive_root_safe_prime(p: int, q: int) -> int:
    """
    Finds a primitive root g for safe prime p = 2q + 1.
    Since p is a safe prime, factors of p-1 are {2, q}.
    """
    # Try 2 first (Works ~50% of the time and is most efficient)
    if is_valid_generator(2, p, q):
        return 2
    
    # Try small primes
    for g in [3, 5, 7, 11, 13, 17]:
        if is_valid_generator(g, p, q):
            return g
            
    # Fallback to random search
    while True:
        g = secrets.randbelow(p - 2) + 2
        if is_valid_generator(g, p, q):
            return g

def is_valid_generator(g: int, p: int, q: int) -> bool:
    """Checks if g is a primitive root modulo p (where p=2q+1)."""
    # Order must not be 1
    if g == 1: return False
    # Order must not be 2: g^2 != 1
    if pow(g, 2, p) == 1: return False
    # Order must not be q: g^q != 1
    if pow(g, q, p) == 1: return False
    return True


# ==================== ELGAMAL KEY GENERATION & OPERATIONS ====================

class ElGamalKeys:
    """Container for ElGamal key pair"""
    def __init__(self, p: int, g: int, x: int, y: int):
        self.p = p  # Prime modulus
        self.g = g  # Generator
        self.x = x  # Private key
        self.y = y  # Public key (y = g^x mod p)


def generate_elgamal_keys(bit_length: int = 2048) -> ElGamalKeys:
    """
    Generate ElGamal key pair using Optimized Safe Primes.
    """
    # Use the optimized generator
    p, q, g = generate_safe_prime(bit_length)
    
    # Generate private key x in [1, p-2]
    x = secrets.randbelow(p - 2) + 1
    
    # Compute public key y = g^x mod p (Manual Exp required here)
    y = modular_exponentiation(g, x, p)
    
    return ElGamalKeys(p, g, x, y)


def elgamal_encrypt(message: int, public_key: Tuple[int, int, int]) -> Tuple[int, int]:
    """
    [cite_start]ElGamal Encryption (Manual Implementation) [cite: 18]
    Args:
        message: Message as integer (m)
        public_key: Tuple of (p, g, y)
    """
    p, g, y = public_key
    
    # Select random k in [1, p-2]
    k = secrets.randbelow(p - 2) + 1
    
    # Compute c1 = g^k mod p
    c1 = modular_exponentiation(g, k, p)
    
    # Compute c2 = m * y^k mod p
    y_k = modular_exponentiation(y, k, p)
    c2 = (message * y_k) % p
    
    return c1, c2


def elgamal_decrypt(ciphertext: Tuple[int, int], private_key: Tuple[int, int]) -> int:
    """
    [cite_start]ElGamal Decryption (Manual Implementation) [cite: 19]
    Args:
        ciphertext: Tuple of (c1, c2)
        private_key: Tuple of (p, x)
    """
    c1, c2 = ciphertext
    p, x = private_key
    
    # Compute s = c1^x mod p
    s = modular_exponentiation(c1, x, p)
    
    # Compute s^-1 mod p
    s_inv = modular_inverse(s, p)
    
    # Compute m = c2 * s^-1 mod p
    message = (c2 * s_inv) % p
    
    return message


# ==================== ELGAMAL DIGITAL SIGNATURES ====================

def elgamal_sign(message_hash: int, private_key: Tuple[int, int, int]) -> Tuple[int, int]:
    """
    [cite_start]ElGamal Digital Signature (Manual Implementation) [cite: 21]
    Returns (r, s)
    """
    p, g, x = private_key
    p_minus_1 = p - 1
    
    while True:
        # Select random k such that gcd(k, p-1) = 1
        k = secrets.randbelow(p_minus_1 - 1) + 1
        gcd, k_inv, _ = extended_gcd(k, p_minus_1)
        if gcd == 1:
            # k_inv might be negative from extended_gcd, fix it
            k_inv = (k_inv % p_minus_1 + p_minus_1) % p_minus_1
            break
    
    # Compute r = g^k mod p
    r = modular_exponentiation(g, k, p)
    
    # Compute s = (H(m) - x*r) * k^-1 mod (p-1)
    # Ensure (H(m) - x*r) is handled correctly with python's modulo
    s = ((message_hash - x * r) * k_inv) % p_minus_1
    
    return r, s


def elgamal_verify(message_hash: int, signature: Tuple[int, int], public_key: Tuple[int, int, int]) -> bool:
    """
    [cite_start]ElGamal Signature Verification (Manual Implementation) [cite: 22]
    """
    r, s = signature
    p, g, y = public_key
    
    # Check if 0 < r < p
    if not (0 < r < p):
        return False
    
    # Compute g^H(m) mod p
    left = modular_exponentiation(g, message_hash, p)
    
    # Compute y^r * r^s mod p
    yr = modular_exponentiation(y, r, p)
    rs = modular_exponentiation(r, s, p)
    right = (yr * rs) % p
    
    return left == right


# ==================== HYBRID ENCRYPTION / HELPERS ====================

def bytes_to_int(data: bytes) -> int:
    """Convert bytes to integer"""
    return int.from_bytes(data, byteorder='big')


def int_to_bytes(num: int, length: Optional[int] = None) -> bytes:
    """Convert integer to bytes"""
    if length is None:
        length = (num.bit_length() + 7) // 8
    return num.to_bytes(length, byteorder='big')


def elgamal_encrypt_bytes(data: bytes, public_key: Tuple[int, int, int]) -> Tuple[int, int]:
    """Encrypt bytes using ElGamal (for key exchange)"""
    message_int = bytes_to_int(data)
    if message_int >= public_key[0]:
        raise ValueError("Message too large for prime p")
    return elgamal_encrypt(message_int, public_key)


def elgamal_decrypt_bytes(ciphertext: Tuple[int, int], private_key: Tuple[int, int], length: int = 32) -> bytes:
    """Decrypt ElGamal ciphertext to bytes"""
    message_int = elgamal_decrypt(ciphertext, private_key)
    return int_to_bytes(message_int, length)


# ==================== HASHING AND HMAC ====================

def sha256_hash(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()

def sha256_hash_int(data: bytes) -> int:
    return bytes_to_int(sha256_hash(data))

def compute_hmac(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha256).digest()

def verify_hmac(key: bytes, data: bytes, tag: bytes) -> bool:
    expected = compute_hmac(key, data)
    return hmac.compare_digest(expected, tag)


# ==================== AES ENCRYPTION (for Phase 3) ====================

def aes_encrypt_cbc(key: bytes, plaintext: bytes, iv: Optional[bytes] = None) -> Tuple[bytes, bytes]:
    """Encrypt using AES-256-CBC"""
    if len(key) != 32:
        raise ValueError("Key must be 32 bytes for AES-256")
    
    if iv is None:
        iv = secrets.token_bytes(16)
    
    cipher = AES.new(key, AES.MODE_CBC, iv)
    ciphertext = cipher.encrypt(pad(plaintext, AES.block_size))
    
    return ciphertext, iv


def aes_decrypt_cbc(key: bytes, ciphertext: bytes, iv: bytes) -> bytes:
    """Decrypt using AES-256-CBC"""
    if len(key) != 32:
        raise ValueError("Key must be 32 bytes for AES-256")
    
    cipher = AES.new(key, AES.MODE_CBC, iv)
    plaintext = unpad(cipher.decrypt(ciphertext), AES.block_size)
    
    return plaintext


# ==================== NETWORK HELPERS ====================

def recv_exact(sock, n: int) -> bytes:
    """Receive exactly n bytes from socket"""
    data = b''
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise ConnectionError("Connection closed before receiving all data")
        data += chunk
    return data


# ==================== UTILITY FUNCTIONS ====================

def generate_random_bytes(length: int) -> bytes:
    """Generate cryptographically secure random bytes"""
    return secrets.token_bytes(length)


def derive_session_key(shared_key: bytes, ts_i: int, ts_mcc: int, rn_i: bytes, rn_mcc: bytes) -> bytes:
    """Derive session key using SHA-256"""
    data = shared_key + struct.pack('!Q', ts_i) + struct.pack('!Q', ts_mcc) + rn_i + rn_mcc
    return sha256_hash(data)


def derive_group_key(session_keys: list, mcc_private_key: int) -> bytes:
    """Derive group key for fleet-wide broadcasting"""
    # GK = H(SK1 || SK2 || ... || SKn || KR_MCC)
    # We sort keys or ensure order is deterministic in the main logic
    data = b''.join(session_keys) + int_to_bytes(mcc_private_key)
    return sha256_hash(data)


# ==================== SERIALIZATION HELPERS ====================

def serialize_elgamal_ciphertext(c1: int, c2: int) -> bytes:
    """Serialize ElGamal ciphertext to bytes"""
    c1_bytes = int_to_bytes(c1)
    c2_bytes = int_to_bytes(c2)
    return struct.pack('!I', len(c1_bytes)) + c1_bytes + struct.pack('!I', len(c2_bytes)) + c2_bytes


def deserialize_elgamal_ciphertext(data: bytes) -> Tuple[int, int]:
    """Deserialize ElGamal ciphertext from bytes"""
    offset = 0
    c1_len = struct.unpack('!I', data[offset:offset+4])[0]
    offset += 4
    c1 = bytes_to_int(data[offset:offset+c1_len])
    offset += c1_len
    c2_len = struct.unpack('!I', data[offset:offset+4])[0]
    offset += 4
    c2 = bytes_to_int(data[offset:offset+c2_len])
    return c1, c2


def serialize_signature(r: int, s: int) -> bytes:
    """Serialize ElGamal signature to bytes"""
    r_bytes = int_to_bytes(r)
    s_bytes = int_to_bytes(s)
    return struct.pack('!I', len(r_bytes)) + r_bytes + struct.pack('!I', len(s_bytes)) + s_bytes


def deserialize_signature(data: bytes) -> Tuple[int, int]:
    """Deserialize ElGamal signature from bytes"""
    offset = 0
    r_len = struct.unpack('!I', data[offset:offset+4])[0]
    offset += 4
    r = bytes_to_int(data[offset:offset+r_len])
    offset += r_len
    s_len = struct.unpack('!I', data[offset:offset+4])[0]
    offset += 4
    s = bytes_to_int(data[offset:offset+s_len])
    return r, s