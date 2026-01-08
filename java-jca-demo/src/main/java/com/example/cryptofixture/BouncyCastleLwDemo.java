package com.example.cryptofixture;

import org.bouncycastle.crypto.Digest;
import org.bouncycastle.crypto.Mac;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.engines.AESEngine;
import org.bouncycastle.crypto.macs.HMac;
import org.bouncycastle.crypto.modes.GCMBlockCipher;
import org.bouncycastle.crypto.params.AEADParameters;
import org.bouncycastle.crypto.params.KeyParameter;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;

public class BouncyCastleLwDemo {

  public static void main(String[] args) {
    bcHashAndHmac();
    bcAesGcm();
    System.out.println("BC lightweight demo completed (runtime success not required for CBOM scanning).");
  }

  static void bcHashAndHmac() {
    byte[] msg = "hello".getBytes(StandardCharsets.UTF_8);

    Digest d = new SHA256Digest();
    d.update(msg, 0, msg.length);
    byte[] out = new byte[d.getDigestSize()];
    d.doFinal(out, 0);

    byte[] key = new byte[32];
    new SecureRandom().nextBytes(key);

    Mac hmac = new HMac(new SHA256Digest());
    hmac.init(new KeyParameter(key));
    hmac.update(msg, 0, msg.length);
    byte[] tag = new byte[hmac.getMacSize()];
    hmac.doFinal(tag, 0);
  }

  static void bcAesGcm() {
    byte[] key = new byte[32];
    byte[] nonce = new byte[12];
    new SecureRandom().nextBytes(key);
    new SecureRandom().nextBytes(nonce);

    GCMBlockCipher gcm = new GCMBlockCipher(new AESEngine());
    AEADParameters params = new AEADParameters(new KeyParameter(key), 128, nonce);
    gcm.init(true, params);

    byte[] pt = "secret".getBytes(StandardCharsets.UTF_8);
    byte[] ct = new byte[gcm.getOutputSize(pt.length)];
    int n = gcm.processBytes(pt, 0, pt.length, ct, 0);
    try {
      gcm.doFinal(ct, n);
    } catch (Exception ignored) {
      // Not important for detection; Hyperion scans source code.
    }
  }
}

