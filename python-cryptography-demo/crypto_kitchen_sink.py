from __future__ import annotations

import os
import ssl
import hashlib
import hmac as py_hmac

from cryptography.hazmat.primitives import hashes, hmac
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

from cryptography.hazmat.primitives.asymmetric import rsa, ec, ed25519, padding
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import utils as asym_utils


def main() -> None:
    # Hashes (stdlib + cryptography)
    _ = hashlib.sha256(b"hello").digest()
    _ = hashlib.sha3_256(b"hello").digest()

    digest = hashes.Hash(hashes.SHA256())
    digest.update(b"hello")
    _ = digest.finalize()

    # HMAC (stdlib + cryptography)
    _ = py_hmac.new(os.urandom(32), b"payload", hashlib.sha256).digest()

    hm = hmac.HMAC(os.urandom(32), hashes.SHA256())
    hm.update(b"payload")
    _ = hm.finalize()

    # KDF
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=os.urandom(16), iterations=100_000)
    _ = kdf.derive(b"password")

    # Symmetric AEAD
    aesgcm = AESGCM(os.urandom(32))
    nonce = os.urandom(12)
    ct = aesgcm.encrypt(nonce, b"secret", b"aad")
    _ = aesgcm.decrypt(nonce, ct, b"aad")

    ch = ChaCha20Poly1305(os.urandom(32))
    nonce2 = os.urandom(12)
    ct2 = ch.encrypt(nonce2, b"secret", b"aad")
    _ = ch.decrypt(nonce2, ct2, b"aad")

    # Asymmetric keys
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    ec_key = ec.generate_private_key(ec.SECP256R1())
    ed_key = ed25519.Ed25519PrivateKey.generate()

    # RSA OAEP encrypt/decrypt
    pub = rsa_key.public_key()
    rsa_ct = pub.encrypt(
        b"rsa",
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    _ = rsa_key.decrypt(
        rsa_ct,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )

    # Signatures
    msg = b"data"

    rsa_sig = rsa_key.sign(
        msg,
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
        hashes.SHA256(),
    )
    rsa_key.public_key().verify(
        rsa_sig,
        msg,
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
        hashes.SHA256(),
    )

    ec_sig = ec_key.sign(msg, ec.ECDSA(hashes.SHA256()))
    ec_key.public_key().verify(ec_sig, msg, ec.ECDSA(hashes.SHA256()))

    ed_sig = ed_key.sign(msg)
    ed_key.public_key().verify(ed_sig, msg)

    # TLS/SSL context (HTTPS-style wiring)
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    # (Cipher suites vary by platform/OpenSSL; setting is optional for detection)
    _ = ctx

    # Serialization (keys/certs are also crypto assets)
    _ = rsa_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )

    print("Python crypto kitchen sink completed.")


if __name__ == "__main__":
    main()

