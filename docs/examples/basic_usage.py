"""Example: using CryptoCore as a Python library."""

from cryptocore.modes.gcm import GCM
from cryptocore.kdf import pbkdf2_hmac_sha256

def main():
    # 1. Derive a key from password
    salt = b"\xaa" * 16
    key = pbkdf2_hmac_sha256(b"my_password", salt, iterations=100_000, dklen=16)
    print(f"Derived key: {key.hex()}")

    # 2. Encrypt with GCM + AAD
    gcm = GCM(key)
    plaintext = b"Secret message"
    aad = b"metadata"
    ciphertext = gcm.encrypt(plaintext, aad)
    print(f"Ciphertext: {ciphertext.hex()}")

    # 3. Decrypt
    gcm2 = GCM(key, gcm.nonce)
    decrypted = gcm2.decrypt(ciphertext, aad)
    print(f"Decrypted: {decrypted.decode()}")

if __name__ == "__main__":
    main()