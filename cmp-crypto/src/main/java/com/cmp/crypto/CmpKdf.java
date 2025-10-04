
package com.cmp.crypto;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.Objects;

public final class CmpKdf {

    public static final String DOMAIN_DS  = "CMP|DS|";
    public static final String DOMAIN_DOC = "CMP|DOC|";
    public static final String DOMAIN_KW  = "CMP|KW|";
    public static final String DOMAIN_TD  = "CMP|TD|";
    public static final String DOMAIN_CT  = "CMP|CT|";
    public static final String DOMAIN_ST  = "CMP|ST|";
    public static final String DOMAIN_SK  = "CMP|SK|";
    public static final String DOMAIN_CAP = "CMP|CAP|";

    private static final String HMAC_SHA256 = "HmacSHA256";
    private static final int HASH_LEN = 32;

    private CmpKdf(){}

    public static byte[] hkdfExtract(byte[] salt, byte[] ikm) {
        if (ikm == null) throw new IllegalArgumentException("ikm null");
        if (salt == null) salt = new byte[HASH_LEN];
        return hmacSha256(salt, ikm);
    }
    public static byte[] hkdfExpand(byte[] prk, byte[] info) {
        if (prk == null) throw new IllegalArgumentException("prk null");
        if (info == null) info = new byte[0];
        // L=32 single block
        return hmacSha256(prk, concat(info, new byte[]{0x01}));
    }

    public static byte[] deriveDsKey(byte[] kRoot, byte[] salt, String dsId) {
        requireLen(kRoot, 16, 64, "kRoot");
        byte[] prk = hkdfExtract(salt, kRoot);
        return hkdfExpand(prk, utf8(DOMAIN_DS + nonEmpty(dsId,"dsId")));
    }
    public static byte[] deriveKeywordKey(byte[] kDs, String keyword) {
        requireLen(kDs, HASH_LEN, HASH_LEN, "kDs");
        return hmacSha256(kDs, utf8(DOMAIN_KW + nonEmpty(keyword,"keyword")));
    }
    public static byte[] deriveTrapdoor(byte[] kW, byte[] state) {
        requireLen(kW, HASH_LEN, HASH_LEN, "kW");
        Objects.requireNonNull(state,"state");
        return hmacSha256(kW, concat(utf8(DOMAIN_TD), state));
    }
    public static byte[] deriveCt(byte[] kW, byte[] state) {
        requireLen(kW, HASH_LEN, HASH_LEN, "kW");
        Objects.requireNonNull(state,"state");
        return hmacSha256(kW, concat(utf8(DOMAIN_CT), state));
    }
    public static byte[] deriveSk(byte[] kDs, String dsId, long i, byte[] st_i, byte[] st_ip1) {
        requireLen(kDs, HASH_LEN, HASH_LEN, "kDs");
        Objects.requireNonNull(st_i,"st_i");
        Objects.requireNonNull(st_ip1,"st_ip1");
        return hmacSha256(kDs, concat(utf8(DOMAIN_SK), utf8(nonEmpty(dsId,"dsId")), longBE(i), st_i, st_ip1));
    }
    public static byte[] deriveNextState(byte[] kDs, String dsId, long i, byte[] st_i, byte[] sk_i) {
        requireLen(kDs, HASH_LEN, HASH_LEN, "kDs");
        Objects.requireNonNull(st_i,"st_i");
        Objects.requireNonNull(sk_i,"sk_i");
        return hmacSha256(kDs, concat(utf8(DOMAIN_ST), utf8(nonEmpty(dsId,"dsId")), longBE(i), st_i, sk_i));
    }

    public static byte[] xorMaskWithCt(byte[] ctKey, long seq, byte[] payload) {
        requireLen(ctKey, HASH_LEN, HASH_LEN, "ctKey");
        if (payload == null) payload = new byte[0];
        byte[] mask = hmacSha256(ctKey, concat(utf8("mask"), longBE(seq)));
        byte[] out = Arrays.copyOf(payload, payload.length);
        for (int i = 0; i < out.length; i++) out[i] ^= mask[i % mask.length];
        return out;
    }

    public static byte[] hmacSha256(byte[] key, byte[] data) {
        try {
            Mac mac = Mac.getInstance(HMAC_SHA256);
            mac.init(new SecretKeySpec(key, HMAC_SHA256));
            return mac.doFinal(data);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HMAC-SHA256 unavailable", e);
        }
    }

    public static byte[] utf8(String s){ return s==null? new byte[0]: s.getBytes(StandardCharsets.UTF_8); }
    public static byte[] concat(byte[]... ps){
        int n=0; for(byte[] p: ps) n+= (p==null?0:p.length);
        ByteBuffer b = ByteBuffer.allocate(n);
        for(byte[] p: ps){ if(p!=null) b.put(p); }
        return b.array();
    }
    public static byte[] longBE(long v){ return ByteBuffer.allocate(8).order(ByteOrder.BIG_ENDIAN).putLong(v).array(); }
    private static void requireLen(byte[] k, int min, int max, String name){
        if (k==null) throw new IllegalArgumentException(name+" null");
        if (k.length<min || k.length>max) throw new IllegalArgumentException(name+" length "+k.length+" not in ["+min+","+max+"]");
    }
    private static String nonEmpty(String s, String name){
        if (s==null || s.isBlank()) throw new IllegalArgumentException(name+" blank");
        return s;
    }
}
