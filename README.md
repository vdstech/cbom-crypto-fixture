# cbom-crypto-fixture
# CBOM Crypto Fixture (for CBOMkit Hyperion)

This repository intentionally calls a wide spread of cryptographic APIs so that CBOMkit Hyperion /
Sonar Cryptography Plugin can detect them and generate a rich CBOM.

## What this covers
- Hashing: SHA-256 / SHA3-256
- HMAC: HmacSHA256 / HmacSHA512
- KDF: PBKDF2WithHmacSHA256
- Symmetric encryption: AES-GCM, AES-CBC-PKCS5, ChaCha20-Poly1305
- Asymmetric encryption: RSA OAEP
- Key generation: AES, RSA, EC, Ed25519
- Key agreement: ECDH
- Digital signatures: SHA256withRSA, SHA256withECDSA, Ed25519
- RNG: SecureRandom
- Keystore & certificates: KeyStore, CertificateFactory (X.509)
- TLS/HTTPS: SSLContext (TLSv1.3), HttpsURLConnection

## How to scan with CBOMkit (UI)
Start CBOMkit, then scan this git URL.
CBOMkit default UI is typically available on http://localhost:8001 (per cbomkit README).

Tip: For best results, scan in a CI pipeline that builds the Java module first (or use SonarQube with the plugin).

## Running the demos (optional)
Java:
  cd java-jca-demo
  mvn -q -DskipTests package
  mvn -q exec:java -Dexec.mainClass=com.example.cryptofixture.CryptoKitchenSink
  mvn -q exec:java -Dexec.mainClass=com.example.cryptofixture.TlsHttpsDemo
  mvn -q exec:java -Dexec.mainClass=com.example.cryptofixture.BouncyCastleLwDemo

Python:
  cd python-cryptography-demo
  python -m venv .venv && . .venv/bin/activate
  pip install -U pip
  pip install -e .
  python crypto_kitchen_sink.py

