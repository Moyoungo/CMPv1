package com.cmp.crypto;
import javax.crypto.Mac; import javax.crypto.SecretKey;
public final class HmacSha256Prf {
  public static byte[] eval(SecretKey key, byte[] input) throws java.security.GeneralSecurityException {
    Mac mac = Mac.getInstance("HmacSHA256"); mac.init(key); return mac.doFinal(input);
  }
}