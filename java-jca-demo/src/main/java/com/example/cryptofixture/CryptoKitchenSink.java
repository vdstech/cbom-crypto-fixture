package com.example.cryptofixture;

import javax.crypto.*;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;
import java.util.Arrays;

public class CryptoKitchenSink {

  public static void main(String[] args) throws Exception {
    // Hashes
    hashDemo("SHA-256");
    hashDemo("SHA3-256");

    // HMAC / MAC
    hmacDemo("HmacSHA256");
    hmacDemo("HmacSHA512");

    // KDF
    pbkdf2Demo();

    // Symmetric encryption
    aesGcmDemo();
    aesCbcDemo();
    chacha20Poly1305Demo();

    // Asymmetric encryption
    rsaOaepDemo();

    // Key agreement
    ecdhDemo();

    // Digital signatures
    signatureDemoRsa();
    signatureDemoEcdsa();
    signatureDemoEd25519();

    // RNG
    secureRandomDemo();

    // KeyStore / CertificateFactory touches
    keystoreAndX509Demo();

    System.out.println("CryptoKitchenSink completed (runtime success not required for CBOM scanning).");
  }

  static void hashDemo(String alg) throws Exception {
    MessageDigest md = MessageDigest.getInstance(alg);
    byte[] out = md.digest("hello".getBytes(StandardCharsets.UTF_8));
    System.out.println("Hash " + alg + " = " + out.length + " bytes");
  }

  static void hmacDemo(String alg) throws Exception {
    KeyGenerator kg = KeyGenerator.getInstance("HmacSHA256"); // generator name is fine; key material is random
    kg.init(256);
    SecretKey key = kg.generateKey();

    Mac mac = Mac.getInstance(alg);
    mac.init(key);
    byte[] tag = mac.doFinal("payload".getBytes(StandardCharsets.UTF_8));
    System.out.println("HMAC " + alg + " = " + tag.length + " bytes");
  }

  static void pbkdf2Demo() throws Exception {
    char[] password = "changeit".toCharArray();
    byte[] salt = new byte[16];
    SecureRandom.getInstanceStrong().nextBytes(salt);

    SecretKeyFactory skf = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
    PBEKeySpec spec = new PBEKeySpec(password, salt, 100_000, 256);
    SecretKey derived = skf.generateSecret(spec);

    System.out.println("PBKDF2 derived key bytes=" + derived.getEncoded().length);
  }

  static void aesGcmDemo() throws Exception {
    KeyGenerator kg = KeyGenerator.getInstance("AES");
    kg.init(256);
    SecretKey key = kg.generateKey();

    byte[] iv = new byte[12];
    new SecureRandom().nextBytes(iv);

    Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
    c.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, iv));
    c.updateAAD("aad".getBytes(StandardCharsets.UTF_8));
    byte[] ct = c.doFinal("secret".getBytes(StandardCharsets.UTF_8));

    System.out.println("AES-GCM ciphertext bytes=" + ct.length);
  }

  static void aesCbcDemo() throws Exception {
    byte[] keyBytes = new byte[32];
    new SecureRandom().nextBytes(keyBytes);
    SecretKey key = new SecretKeySpec(keyBytes, "AES");

    byte[] iv = new byte[16];
    new SecureRandom().nextBytes(iv);

    Cipher c = Cipher.getInstance("AES/CBC/PKCS5Padding");
    c.init(Cipher.ENCRYPT_MODE, key, new javax.crypto.spec.IvParameterSpec(iv));
    byte[] ct = c.doFinal("cbc-secret".getBytes(StandardCharsets.UTF_8));

    System.out.println("AES-CBC ciphertext bytes=" + ct.length);
  }

  static void chacha20Poly1305Demo() throws Exception {
    KeyGenerator kg = KeyGenerator.getInstance("ChaCha20");
    kg.init(256);
    SecretKey key = kg.generateKey();

    byte[] nonce = new byte[12];
    new SecureRandom().nextBytes(nonce);

    Cipher c = Cipher.getInstance("ChaCha20-Poly1305");
    c.init(Cipher.ENCRYPT_MODE, key, new javax.crypto.spec.ChaCha20ParameterSpec(nonce, 1));
    byte[] ct = c.doFinal("chacha".getBytes(StandardCharsets.UTF_8));

    System.out.println("ChaCha20-Poly1305 ciphertext bytes=" + ct.length);
  }

  static void rsaOaepDemo() throws Exception {
    KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
    kpg.initialize(3072);
    KeyPair kp = kpg.generateKeyPair();

    Cipher rsa = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
    OAEPParameterSpec oaepParams =
        new OAEPParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT);

    rsa.init(Cipher.ENCRYPT_MODE, kp.getPublic(), oaepParams);
    byte[] ct = rsa.doFinal("rsa".getBytes(StandardCharsets.UTF_8));
    System.out.println("RSA-OAEP ciphertext bytes=" + ct.length);
  }

  static void ecdhDemo() throws Exception {
    KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
    kpg.initialize(new ECGenParameterSpec("secp256r1"));
    KeyPair a = kpg.generateKeyPair();
    KeyPair b = kpg.generateKeyPair();

    KeyAgreement ka = KeyAgreement.getInstance("ECDH");
    ka.init(a.getPrivate());
    ka.doPhase(b.getPublic(), true);
    byte[] shared = ka.generateSecret();

    System.out.println("ECDH shared secret bytes=" + shared.length);
  }

  static void signatureDemoRsa() throws Exception {
    KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
    kpg.initialize(3072);
    KeyPair kp = kpg.generateKeyPair();

    Signature sig = Signature.getInstance("SHA256withRSA");
    sig.initSign(kp.getPrivate());
    sig.update("data".getBytes(StandardCharsets.UTF_8));
    byte[] s = sig.sign();
    System.out.println("SHA256withRSA sig bytes=" + s.length);

    // Also touch RSA-PSS (often a separate compliance requirement)
    Signature pss = Signature.getInstance("RSASSA-PSS");
    pss.setParameter(new PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1));
    pss.initSign(kp.getPrivate());
    pss.update("data".getBytes(StandardCharsets.UTF_8));
    byte[] s2 = pss.sign();
    System.out.println("RSASSA-PSS sig bytes=" + s2.length);
  }

  static void signatureDemoEcdsa() throws Exception {
    KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
    kpg.initialize(new ECGenParameterSpec("secp256r1"));
    KeyPair kp = kpg.generateKeyPair();

    Signature sig = Signature.getInstance("SHA256withECDSA");
    sig.initSign(kp.getPrivate());
    sig.update("data".getBytes(StandardCharsets.UTF_8));
    byte[] s = sig.sign();
    System.out.println("SHA256withECDSA sig bytes=" + s.length);
  }

  static void signatureDemoEd25519() throws Exception {
    KeyPairGenerator kpg = KeyPairGenerator.getInstance("Ed25519");
    KeyPair kp = kpg.generateKeyPair();

    Signature sig = Signature.getInstance("Ed25519");
    sig.initSign(kp.getPrivate());
    sig.update("data".getBytes(StandardCharsets.UTF_8));
    byte[] s = sig.sign();
    System.out.println("Ed25519 sig bytes=" + s.length);
  }

  static void secureRandomDemo() throws Exception {
    SecureRandom sr1 = new SecureRandom();
    SecureRandom sr2 = SecureRandom.getInstanceStrong();

    byte[] a = new byte[16];
    byte[] b = new byte[16];
    sr1.nextBytes(a);
    sr2.nextBytes(b);

    System.out.println("SecureRandom bytes=" + Arrays.toString(Arrays.copyOf(a, 4)) + " ...");
  }

  static void keystoreAndX509Demo() throws Exception {
    KeyStore ksJks = KeyStore.getInstance("JKS");
    ksJks.load(null, null); // empty keystore

    KeyStore ksP12 = KeyStore.getInstance("PKCS12");
    ksP12.load(null, null);

    java.security.cert.CertificateFactory cf = java.security.cert.CertificateFactory.getInstance("X.509");

    System.out.println("KeyStore+X509 objects created: " + ksJks.getType() + ", " + ksP12.getType() + ", " + cf.getType());
  }
}

