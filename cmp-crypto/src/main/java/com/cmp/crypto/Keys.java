package com.cmp.crypto;
import javax.crypto.SecretKey; import javax.crypto.spec.SecretKeySpec; import java.util.Base64;
public final class Keys {
  public static SecretKey fromRaw(byte[] b){ return new SecretKeySpec(b, "HmacSHA256"); }
  public static SecretKey fromBase64(String s){ return fromRaw(Base64.getDecoder().decode(s)); }
  public static String toBase64(SecretKey k){ return Base64.getEncoder().encodeToString(k.getEncoded()); }
}