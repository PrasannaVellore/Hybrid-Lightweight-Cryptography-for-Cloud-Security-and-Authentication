import os
import time
import struct
import hashlib
import secrets

from Crypto.Cipher import Blowfish
from Crypto.Util.Padding import pad, unpad

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.exceptions import InvalidSignature


# =====================================================
# TEA ALGORITHM
# =====================================================

class TEA:
    DELTA = 0x9E3779B9
    ROUNDS = 32

    def __init__(self, key):
        if len(key) != 16:
            raise ValueError("TEA requires 128-bit key (16 bytes)")
        self.k = struct.unpack(">4I", key)

    def encrypt_block(self, block):
        v0, v1 = struct.unpack(">2I", block)

        total = 0

        for _ in range(self.ROUNDS):
            total = (total + self.DELTA) & 0xffffffff

            v0 = (
                v0
                + (
                    ((v1 << 4) + self.k[0])
                    ^ (v1 + total)
                    ^ ((v1 >> 5) + self.k[1])
                )
            ) & 0xffffffff

            v1 = (
                v1
                + (
                    ((v0 << 4) + self.k[2])
                    ^ (v0 + total)
                    ^ ((v0 >> 5) + self.k[3])
                )
            ) & 0xffffffff

        return struct.pack(">2I", v0, v1)

    def decrypt_block(self, block):

        v0, v1 = struct.unpack(">2I", block)

        total = (self.DELTA * self.ROUNDS) & 0xffffffff

        for _ in range(self.ROUNDS):

            v1 = (
                v1
                - (
                    ((v0 << 4) + self.k[2])
                    ^ (v0 + total)
                    ^ ((v0 >> 5) + self.k[3])
                )
            ) & 0xffffffff

            v0 = (
                v0
                - (
                    ((v1 << 4) + self.k[0])
                    ^ (v1 + total)
                    ^ ((v1 >> 5) + self.k[1])
                )
            ) & 0xffffffff

            total = (total - self.DELTA) & 0xffffffff

        return struct.pack(">2I", v0, v1)


# =====================================================
# KEY GENERATION PHASE
# =====================================================

def generate_master_key():
    return secrets.token_bytes(16)


def derive_subkeys(master_key):

    digest = hashlib.sha256(master_key).digest()

    blowfish_key = digest[:16]
    tea_key = digest[16:32]

    return blowfish_key, tea_key


# =====================================================
# PREPROCESSING PHASE
# =====================================================

def preprocess(plaintext):

    data = plaintext.encode("utf-8")

    return data


# =====================================================
# BLOWFISH LAYER
# =====================================================

def blowfish_encrypt(data, key):

    iv = secrets.token_bytes(8)

    cipher = Blowfish.new(
        key,
        Blowfish.MODE_CBC,
        iv
    )

    ciphertext = cipher.encrypt(
        pad(data, Blowfish.block_size)
    )

    return iv, ciphertext


def blowfish_decrypt(iv, ciphertext, key):

    cipher = Blowfish.new(
        key,
        Blowfish.MODE_CBC,
        iv
    )

    data = cipher.decrypt(ciphertext)

    return unpad(data, Blowfish.block_size)


# =====================================================
# TEA LAYER
# =====================================================

def tea_encrypt(data, key):

    tea = TEA(key)

    padded = pad(data, 8)

    result = bytearray()

    for i in range(0, len(padded), 8):

        block = padded[i:i + 8]

        result.extend(
            tea.encrypt_block(block)
        )

    return bytes(result)


def tea_decrypt(data, key):

    tea = TEA(key)

    result = bytearray()

    for i in range(0, len(data), 8):

        block = data[i:i + 8]

        result.extend(
            tea.decrypt_block(block)
        )

    return unpad(bytes(result), 8)


# =====================================================
# ECDSA SIGNATURE
# =====================================================

def generate_ecdsa_keys():

    private_key = ec.generate_private_key(
        ec.SECP256R1()
    )

    public_key = private_key.public_key()

    return private_key, public_key


def sign_data(private_key, data):

    signature = private_key.sign(
        data,
        ec.ECDSA(hashes.SHA256())
    )

    return signature


def verify_signature(public_key, data, signature):

    try:
        public_key.verify(
            signature,
            data,
            ec.ECDSA(hashes.SHA256())
        )

        return True

    except InvalidSignature:
        return False


# =====================================================
# HYBRID ENCRYPTION
# =====================================================

def hybrid_encrypt(plaintext):

    master_key = generate_master_key()

    blowfish_key, tea_key = derive_subkeys(
        master_key
    )

    data = preprocess(plaintext)

    iv, blowfish_cipher = blowfish_encrypt(
        data,
        blowfish_key
    )

    final_cipher = tea_encrypt(
        blowfish_cipher,
        tea_key
    )

    cipher_hash = hashlib.sha256(
        final_cipher
    ).digest()

    private_key, public_key = generate_ecdsa_keys()

    signature = sign_data(
        private_key,
        cipher_hash
    )

    packet = {
        "iv": iv,
        "ciphertext": final_cipher,
        "signature": signature,
        "master_key": master_key
    }

    return packet, private_key, public_key


# =====================================================
# HYBRID DECRYPTION
# =====================================================

def hybrid_decrypt(packet, public_key):

    master_key = packet["master_key"]

    blowfish_key, tea_key = derive_subkeys(
        master_key
    )

    ciphertext = packet["ciphertext"]

    received_signature = packet["signature"]

    current_hash = hashlib.sha256(
        ciphertext
    ).digest()

    if not verify_signature(
            public_key,
            current_hash,
            received_signature):

        raise Exception(
            "Digital Signature Verification Failed"
        )

    blowfish_cipher = tea_decrypt(
        ciphertext,
        tea_key
    )

    plaintext_bytes = blowfish_decrypt(
        packet["iv"],
        blowfish_cipher,
        blowfish_key
    )

    return plaintext_bytes.decode("utf-8")


# =====================================================
# PERFORMANCE METRICS
# =====================================================

def calculate_throughput(size_bytes, enc_time):

    return size_bytes / enc_time


# =====================================================
# MAIN TEST
# =====================================================

def main():

    plaintext = """
Hybrid Blowfish TEA Lightweight Cryptographic
Framework for Cloud-IoT Security
"""

    print("\nOriginal Text:")
    print(plaintext)

    enc_start = time.perf_counter()

    packet, private_key, public_key = hybrid_encrypt(
        plaintext
    )

    enc_end = time.perf_counter()

    encryption_time = enc_end - enc_start

    dec_start = time.perf_counter()

    recovered_text = hybrid_decrypt(
        packet,
        public_key
    )

    dec_end = time.perf_counter()

    decryption_time = dec_end - dec_start

    throughput = calculate_throughput(
        len(plaintext.encode()),
        encryption_time
    )

    print("\nCiphertext (HEX):")
    print(packet["ciphertext"].hex())

    print("\nRecovered Text:")
    print(recovered_text)

    print("\nPerformance Results")
    print("-" * 40)

    print(
        f"Encryption Time : {encryption_time:.6f} sec"
    )

    print(
        f"Decryption Time : {decryption_time:.6f} sec"
    )

    print(
        f"Throughput      : {throughput:.2f} Bytes/sec"
    )

    print(
        f"Cipher Length   : {len(packet['ciphertext'])} bytes"
    )

    print(
        f"SHA256 Hash     : "
        f"{hashlib.sha256(packet['ciphertext']).hexdigest()}"
    )

    print(
        "\nDigital Signature Verification : SUCCESS"
    )


if __name__ == "__main__":
    main()