"""
Cryptographic Utilities for Secure UAV C2 System
Manual implementation of ElGamal cryptosystem and supporting functions
No high-level cryptographic libraries used for core operations
"""

import hashlib
import hmac
import secrets
import math
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad


# ============================================================================
# MODULAR ARITHMETIC FUNCTIONS
# ============================================================================

def mod_exp(base, exponent, modulus):
    """
    Compute (base^exponent) mod modulus using square-and-multiply algorithm
    Manual implementation - does NOT use Python's built-in pow()
    
    Args:
        base: Base integer
        exponent: Exponent integer
        modulus: Modulus integer
    
    Returns:
        Result of modular exponentiation
    """
    if modulus == 1:
        return 0
    
    result = 1
    base = base % modulus
    
    while exponent > 0:
        # If exponent is odd, multiply base with result
        if exponent % 2 == 1:
            result = (result * base) % modulus
        
        # Square the base and halve the exponent
        exponent = exponent >> 1  # Divide by 2
        base = (base * base) % modulus
    
    return result


def extended_gcd(a, b):
    """
    Extended Euclidean Algorithm
    Returns (gcd, x, y) such that a*x + b*y = gcd(a, b)
    
    Args:
        a: First integer
        b: Second integer
    
    Returns:
        Tuple (gcd, x, y)
    """
    if a == 0:
        return (b, 0, 1)
    
    gcd, x1, y1 = extended_gcd(b % a, a)
    
    x = y1 - (b // a) * x1
    y = x1
    
    return (gcd, x, y)


def mod_inverse(a, m):
    """
    Compute modular multiplicative inverse of a modulo m
    Returns a^(-1) mod m
    
    Args:
        a: Integer to invert
        m: Modulus
    
    Returns:
        Modular inverse of a mod m
    
    Raises:
        ValueError: If gcd(a, m) != 1 (no inverse exists)
    """
    gcd, x, _ = extended_gcd(a % m, m)
    
    if gcd != 1:
        raise ValueError(f"Modular inverse does not exist for {a} mod {m}")
    
    # Ensure positive result in range [1, m-1]
    return (x % m + m) % m


# ============================================================================
# PRIME NUMBER GENERATION AND TESTING
# ============================================================================

def miller_rabin_test(n, rounds=40):
    """
    Miller-Rabin primality test
    
    Args:
        n: Number to test for primality
        rounds: Number of test rounds (more rounds = higher confidence)
    
    Returns:
        True if n is probably prime, False if definitely composite
    """
    if n < 2:
        return False
    if n == 2 or n == 3:
        return True
    if n % 2 == 0:
        return False
    
    # Write n-1 as 2^r * d
    r, d = 0, n - 1
    while d % 2 == 0:
        r += 1
        d //= 2
    
    # Perform rounds of testing
    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2  # Random in [2, n-2]
        x = mod_exp(a, d, n)
        
        if x == 1 or x == n - 1:
            continue
        
        for _ in range(r - 1):
            x = mod_exp(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    
    return True


# Alias for backward compatibility
miller_rabin = miller_rabin_test


def generate_large_prime(bit_length):
    """
    Generate a prime number of specified bit length
    Ensures 2^(bit_length-1) < prime < 2^bit_length
    
    Args:
        bit_length: Desired bit length of prime
    
    Returns:
        Prime number of specified bit length
    """
    while True:
        # Generate random odd number in correct range
        candidate = secrets.randbits(bit_length)
        
        # Set MSB to ensure correct bit length
        candidate |= (1 << (bit_length - 1))
        
        # Set LSB to ensure odd
        candidate |= 1
        
        # Test for primality
        if miller_rabin_test(candidate, rounds=40):
            return candidate


def prime_factors(n):
    """
    Find prime factors of n (used for generator finding)
    
    Args:
        n: Integer to factorize
    
    Returns:
        List of prime factors
    """
    factors = []
    
    # Check for factor 2
    if n % 2 == 0:
        factors.append(2)
        while n % 2 == 0:
            n //= 2
    
    # Check odd factors up to sqrt(n)
    i = 3
    while i * i <= n:
        if n % i == 0:
            factors.append(i)
            while n % i == 0:
                n //= i
        i += 2
    
    # If n is still greater than 1, it's a prime factor
    if n > 1:
        factors.append(n)
    
    return factors


def find_generator(p):
    """
    Find a primitive root (generator) modulo prime p
    Tests candidates until finding one that generates all elements
    
    Args:
        p: Prime modulus
    
    Returns:
        Generator g such that g is a primitive root mod p
    """
    if p == 2:
        return 1
    
    # Get prime factors of p-1
    factors = prime_factors(p - 1)
    
    # Test candidates starting from 2
    for g in range(2, p):
        # Check if g is a generator
        is_generator = True
        
        for factor in factors:
            # Check if g^((p-1)/factor) ≡ 1 (mod p)
            # If so, g is not a generator
            if mod_exp(g, (p - 1) // factor, p) == 1:
                is_generator = False
                break
        
        if is_generator:
            return g
    
    raise ValueError(f"No generator found for prime {p}")


# ============================================================================
# ELGAMAL KEY GENERATION
# ============================================================================

def generate_elgamal_keys(security_level):
    """
    Generate ElGamal key pair
    
    Args:
        security_level: Bit length of prime p (e.g., 2048)
    
    Returns:
        Dictionary containing:
            - p: Large prime modulus
            - g: Generator (primitive root mod p)
            - x: Private key (random in [1, p-2])
            - y: Public key (g^x mod p)
    """
    print(f"Generating {security_level}-bit ElGamal keys...")
    
    # Generate large prime p
    print("  Generating prime p...")
    p = generate_large_prime(security_level)
    
    # Find generator g
    print("  Finding generator g...")
    g = find_generator(p)
    
    # Generate private key x (random in [1, p-2])
    print("  Generating private key x...")
    x = secrets.randbelow(p - 2) + 1
    
    # Compute public key y = g^x mod p
    print("  Computing public key y...")
    y = mod_exp(g, x, p)
    
    print("  Key generation complete!")
    
    return {
        'p': p,
        'g': g,
        'x': x,
        'y': y
    }


# ============================================================================
# ELGAMAL ENCRYPTION
# ============================================================================

def elgamal_encrypt(message, public_key):
    """
    Encrypt message using ElGamal public key encryption
    
    Args:
        message: Integer message (must be < p)
        public_key: Dictionary with keys 'p', 'g', 'y'
    
    Returns:
        Tuple (c1, c2) representing ciphertext
    """
    p = public_key['p']
    g = public_key['g']
    y = public_key['y']
    
    # Ensure message is an integer and < p
    if isinstance(message, bytes):
        message = bytes_to_int(message)
    
    if message >= p:
        raise ValueError(f"Message must be less than p")
    
    # Generate random ephemeral key k in [1, p-2]
    k = secrets.randbelow(p - 2) + 1
    
    # Compute c1 = g^k mod p
    c1 = mod_exp(g, k, p)
    
    # Compute c2 = (m * y^k) mod p
    c2 = (message * mod_exp(y, k, p)) % p
    
    return (c1, c2)


def elgamal_decrypt(ciphertext, private_key):
    """
    Decrypt ElGamal ciphertext using private key
    
    Args:
        ciphertext: Tuple (c1, c2)
        private_key: Dictionary with keys 'p', 'x'
    
    Returns:
        Decrypted message (integer)
    """
    c1, c2 = ciphertext
    p = private_key['p']
    x = private_key['x']
    
    # Compute shared secret s = c1^x mod p
    s = mod_exp(c1, x, p)
    
    # Compute modular inverse of s
    s_inv = mod_inverse(s, p)
    
    # Recover message m = (c2 * s^(-1)) mod p
    message = (c2 * s_inv) % p
    
    return message


# ============================================================================
# ELGAMAL DIGITAL SIGNATURE
# ============================================================================

def elgamal_sign(message_hash, private_key):
    """
    Generate ElGamal digital signature
    
    Args:
        message_hash: Hash of message (as integer or bytes)
        private_key: Dictionary with keys 'p', 'g', 'x'
    
    Returns:
        Signature tuple (r, s)
    """
    p = private_key['p']
    g = private_key['g']
    x = private_key['x']
    
    # Convert hash to integer if needed
    if isinstance(message_hash, bytes):
        h = bytes_to_int(message_hash)
    else:
        h = message_hash
    
    while True:
        # Generate random k such that gcd(k, p-1) = 1
        k = secrets.randbelow(p - 2) + 1
        
        # Check if gcd(k, p-1) = 1
        gcd, _, _ = extended_gcd(k, p - 1)
        if gcd != 1:
            continue
        
        # Compute r = g^k mod p
        r = mod_exp(g, k, p)
        
        if r == 0:
            continue
        
        # Compute k^(-1) mod (p-1)
        k_inv = mod_inverse(k, p - 1)
        
        # Compute s = (h - x*r) * k^(-1) mod (p-1)
        s = ((h - x * r) * k_inv) % (p - 1)
        
        if s == 0:
            continue
        
        return (r, s)


def elgamal_verify(message_hash, signature, public_key):
    """
    Verify ElGamal digital signature
    
    Args:
        message_hash: Hash of message (as integer or bytes)
        signature: Tuple (r, s)
        public_key: Dictionary with keys 'p', 'g', 'y'
    
    Returns:
        True if signature is valid, False otherwise
    """
    r, s = signature
    p = public_key['p']
    g = public_key['g']
    y = public_key['y']
    
    # Verify r is in valid range
    if r <= 0 or r >= p:
        return False
    
    # Convert hash to integer if needed
    if isinstance(message_hash, bytes):
        h = bytes_to_int(message_hash)
    else:
        h = message_hash
    
    # Compute left side: g^h mod p
    left = mod_exp(g, h, p)
    
    # Compute right side: (y^r * r^s) mod p
    right = (mod_exp(y, r, p) * mod_exp(r, s, p)) % p
    
    return left == right


# ============================================================================
# HELPER CRYPTOGRAPHIC FUNCTIONS
# ============================================================================

def sha256_hash(data):
    """
    Compute SHA-256 hash of data
    
    Args:
        data: Data to hash (bytes or string)
    
    Returns:
        Hash digest as bytes
    """
    if isinstance(data, str):
        data = data.encode('utf-8')
    
    return hashlib.sha256(data).digest()


def sha256_hash_int(data):
    """
    Compute SHA-256 hash and return as integer
    
    Args:
        data: Data to hash (bytes or string)
    
    Returns:
        Hash as integer
    """
    return bytes_to_int(sha256_hash(data))


def hmac_sha256(key, data):
    """
    Compute HMAC-SHA256
    
    Args:
        key: Secret key (bytes)
        data: Data to authenticate (bytes or string)
    
    Returns:
        HMAC digest as bytes
    """
    if isinstance(key, str):
        key = key.encode('utf-8')
    if isinstance(data, str):
        data = data.encode('utf-8')
    
    return hmac.new(key, data, hashlib.sha256).digest()


def aes_encrypt(plaintext, key, iv=None):
    """
    Encrypt data using AES-256-CBC
    
    Args:
        plaintext: Data to encrypt (bytes)
        key: 32-byte encryption key
        iv: 16-byte initialization vector (generated if None)
    
    Returns:
        Tuple (iv, ciphertext)
    """
    if isinstance(plaintext, str):
        plaintext = plaintext.encode('utf-8')
    
    # Ensure key is 32 bytes (256 bits)
    if len(key) != 32:
        key = sha256_hash(key)
    
    # Generate IV if not provided
    if iv is None:
        iv = secrets.token_bytes(16)
    
    cipher = AES.new(key, AES.MODE_CBC, iv)
    ciphertext = cipher.encrypt(pad(plaintext, AES.block_size))
    
    return (iv, ciphertext)


def aes_decrypt(ciphertext, key, iv):
    """
    Decrypt data using AES-256-CBC
    
    Args:
        ciphertext: Encrypted data (bytes)
        key: 32-byte decryption key
        iv: 16-byte initialization vector
    
    Returns:
        Decrypted plaintext (bytes)
    """
    # Ensure key is 32 bytes (256 bits)
    if len(key) != 32:
        key = sha256_hash(key)
    
    cipher = AES.new(key, AES.MODE_CBC, iv)
    plaintext = unpad(cipher.decrypt(ciphertext), AES.block_size)
    
    return plaintext


def generate_random_bytes(length):
    """
    Generate cryptographically secure random bytes
    
    Args:
        length: Number of bytes to generate
    
    Returns:
        Random bytes
    """
    return secrets.token_bytes(length)


def int_to_bytes(integer, length=None):
    """
    Convert integer to byte array
    
    Args:
        integer: Integer to convert
        length: Desired byte length (padded with zeros if needed)
    
    Returns:
        Byte array
    """
    if length is None:
        length = (integer.bit_length() + 7) // 8
    
    return integer.to_bytes(length, byteorder='big')


def bytes_to_int(byte_array):
    """
    Convert byte array to integer
    
    Args:
        byte_array: Bytes to convert
    
    Returns:
        Integer
    """
    return int.from_bytes(byte_array, byteorder='big')


# ============================================================================
# TESTING FUNCTIONS
# ============================================================================

def test_crypto_utils():
    """
    Test all cryptographic functions
    """
    print("\n" + "="*70)
    print("TESTING CRYPTOGRAPHIC UTILITIES")
    print("="*70)
    
    # Test modular exponentiation
    print("\n[TEST] Modular Exponentiation")
    result = mod_exp(3, 5, 7)
    print(f"  3^5 mod 7 = {result} (expected 5)")
    assert result == 5, "Modular exponentiation test failed"
    print("  ✓ Passed")
    
    # Test modular inverse
    print("\n[TEST] Modular Inverse")
    inv = mod_inverse(3, 7)
    print(f"  3^(-1) mod 7 = {inv} (expected 5)")
    assert (3 * inv) % 7 == 1, "Modular inverse test failed"
    print("  ✓ Passed")
    
    # Test ElGamal with small keys (for speed)
    print("\n[TEST] ElGamal Encryption/Decryption (256-bit)")
    keys = generate_elgamal_keys(256)
    message = 12345
    
    public_key = {'p': keys['p'], 'g': keys['g'], 'y': keys['y']}
    private_key = {'p': keys['p'], 'x': keys['x']}
    
    ciphertext = elgamal_encrypt(message, public_key)
    decrypted = elgamal_decrypt(ciphertext, private_key)
    
    print(f"  Original: {message}")
    print(f"  Decrypted: {decrypted}")
    assert message == decrypted, "ElGamal encryption/decryption test failed"
    print("  ✓ Passed")
    
    # Test ElGamal signature
    print("\n[TEST] ElGamal Signature")
    msg_hash = sha256_hash_int(b"Test message")
    signature = elgamal_sign(msg_hash, keys)
    
    valid = elgamal_verify(msg_hash, signature, public_key)
    print(f"  Signature valid: {valid}")
    assert valid, "ElGamal signature verification failed"
    
    # Test with wrong message
    wrong_hash = sha256_hash_int(b"Wrong message")
    invalid = elgamal_verify(wrong_hash, signature, public_key)
    print(f"  Wrong message rejected: {not invalid}")
    assert not invalid, "ElGamal signature should be invalid for wrong message"
    print("  ✓ Passed")
    
    # Test AES encryption
    print("\n[TEST] AES-256-CBC Encryption")
    key = generate_random_bytes(32)
    plaintext = b"Secret message"
    
    iv, ciphertext = aes_encrypt(plaintext, key)
    decrypted = aes_decrypt(ciphertext, key, iv)
    
    print(f"  Original: {plaintext}")
    print(f"  Decrypted: {decrypted}")
    assert plaintext == decrypted, "AES encryption/decryption test failed"
    print("  ✓ Passed")
    
    print("\n" + "="*70)
    print("ALL TESTS PASSED!")
    print("="*70 + "\n")


if __name__ == "__main__":
    test_crypto_utils()
