
package com.cmp.crypto;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.util.Arrays;
public final class HkdfSha256 {
  private HkdfSha256(){}
  private static byte[] hmac(byte[] k, byte[] d){
    try{ Mac m=Mac.getInstance("HmacSHA256"); m.init(new SecretKeySpec(k,"HmacSHA256")); return m.doFinal(d);}catch(Exception e){ throw new RuntimeException(e); }
  }
  public static byte[] extract(byte[] salt, byte[] ikm){ return hmac(salt==null?new byte[32]:salt, ikm); }
  public static byte[] expand(byte[] prk, byte[] info, int len){
    int n=(int)Math.ceil(len/32.0); byte[] t=new byte[0]; byte[] out=new byte[0];
    for(int i=1;i<=n;i++){ byte[] msg=new byte[t.length+(info==null?0:info.length)+1]; System.arraycopy(t,0,msg,0,t.length); if(info!=null) System.arraycopy(info,0,msg,t.length,info.length); msg[msg.length-1]=(byte)i; t=hmac(prk,msg); out=concat(out,t); }
    return Arrays.copyOf(out, len);
  }
  private static byte[] concat(byte[] a, byte[] b){ byte[] o=new byte[a.length+b.length]; System.arraycopy(a,0,o,0,a.length); System.arraycopy(b,0,o,a.length,b.length); return o; }
}
