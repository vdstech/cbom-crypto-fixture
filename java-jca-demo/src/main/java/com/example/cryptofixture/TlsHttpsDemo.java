package com.example.cryptofixture;

import javax.net.ssl.*;
import java.net.URL;
import java.security.KeyStore;

public class TlsHttpsDemo {

  public static void main(String[] args) throws Exception {
    SSLContext ctx = buildTls13Context();

    // Touch HTTPS client usage (even if you don't actually connect at runtime).
    URL url = new URL("https://example.com/");
    HttpsURLConnection con = (HttpsURLConnection) url.openConnection();
    con.setSSLSocketFactory(ctx.getSocketFactory());

    SSLParameters params = new SSLParameters();
    params.setProtocols(new String[] {"TLSv1.3"});
    // Example TLS 1.3 cipher suite (common in hardening baselines)
    params.setCipherSuites(new String[] {"TLS_AES_256_GCM_SHA384"});
    con.setSSLParameters(params);

    System.out.println("TLS/HTTPS demo wired (runtime connection not required for CBOM scanning).");
  }

  static SSLContext buildTls13Context() throws Exception {
    // Trust store (empty for fixture; scanning detects KeyStore + TLS usage)
    KeyStore trustStore = KeyStore.getInstance(KeyStore.getDefaultType());
    trustStore.load(null, null);

    TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
    tmf.init(trustStore);

    // KeyManagerFactory touched as well (typical mTLS wiring)
    KeyStore keyStore = KeyStore.getInstance("PKCS12");
    keyStore.load(null, null);

    KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
    kmf.init(keyStore, "changeit".toCharArray());

    SSLContext ctx = SSLContext.getInstance("TLSv1.3");
    ctx.init(kmf.getKeyManagers(), tmf.getTrustManagers(), null);
    return ctx;
  }
}

