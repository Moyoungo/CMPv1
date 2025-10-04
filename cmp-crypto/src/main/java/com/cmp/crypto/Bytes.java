
package com.cmp.crypto;
public final class Bytes {
    private Bytes(){}
    public static byte[] random(int len){ return com.cmp.crypto.util.Bytes.random(len); }
    public static byte[] hmacSha256(byte[] k, byte[] d){ return com.cmp.crypto.util.Bytes.hmacSha256(k,d); }
    public static byte[] xor(byte[] a, byte[] b){ return com.cmp.crypto.util.Bytes.xor(a,b); }
    public static byte[] concat(byte[]... a){ return com.cmp.crypto.util.Bytes.concat(a); }
    public static byte[] tag(String s){ return com.cmp.crypto.util.Bytes.tag(s); }
}
