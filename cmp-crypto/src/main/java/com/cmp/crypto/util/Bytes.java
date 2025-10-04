
package com.cmp.crypto.util;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
public final class Bytes {
  private static final SecureRandom RNG = new SecureRandom();
  private Bytes(){}
  public static byte[] random(int len){ byte[] x=new byte[len]; RNG.nextBytes(x); return x; }
  public static byte[] hmacSha256(byte[] k, byte[] d){
    try{ Mac m=Mac.getInstance("HmacSHA256"); m.init(new SecretKeySpec(k,"HmacSHA256")); return m.doFinal(d); }
    catch(Exception e){ throw new RuntimeException(e); }
  }
  public static byte[] xor(byte[] a, byte[] b){ if(a.length!=b.length) throw new IllegalArgumentException("len"); byte[] o=new byte[a.length]; for(int i=0;i<a.length;i++) o[i]=(byte)(a[i]^b[i]); return o; }
  public static byte[] concat(byte[]... arrs){ int n=0; for(byte[] a:arrs)n+=a.length; byte[] o=new byte[n]; int p=0; for(byte[] a:arrs){ System.arraycopy(a,0,o,p,a.length); p+=a.length;} return o; }
  public static byte[] tag(String s){ return s.getBytes(StandardCharsets.UTF_8); }
}
