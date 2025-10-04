package com.cmp.index;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.Base64;

/**
 * 负责派生：UT、K1、K2 以及按 t 生成 l/d 掩码。
 * 目前默认采用 KW-ONLY 派生，便于数据源侧独立构建索引。
 * 如需切换为 (Ks, Kw, ST) 模式，仅需替换 k1(), k2() 两处实现。
 */
public final class BucketKeyDerivation {

    private static final String HMAC_ALG = "HmacSHA256";

    private BucketKeyDerivation() {}

    public static byte[] ut(byte[] kw, byte[] st) {
        return hmac(kw, concat("CMP|UT|", st));
    }

    /** K1 = HMAC_{Kw}("CMP|K1|" || ST) */
    public static byte[] k1(byte[] kw, byte[] st) {
        return hmac(kw, concat("CMP|K1|", st));
    }

    /** K2 = HMAC_{Kw}("CMP|K2|" || ST) */
    public static byte[] k2(byte[] kw, byte[] st) {
        return hmac(kw, concat("CMP|K2|", st));
    }

    /** 生成标签 l = HMAC_{K1}(t) */
    public static byte[] label(byte[] k1, long t) {
        return hmac(k1, longToBytes(t));
    }

    /** 生成掩码，用于 ind ⊕ mask(t) */
    public static byte[] docMask(byte[] k2, long t) {
        return hmac(k2, longToBytes(t));
    }

    public static byte[] xorBytes(byte[] data, byte[] mask) {
        byte[] out = Arrays.copyOf(data, data.length);
        for (int i = 0; i < data.length; i++) {
            out[i] = (byte) (data[i] ^ mask[i % mask.length]);
        }
        return out;
    }

    public static String b64(byte[] bytes) {
        return Base64.getEncoder().encodeToString(bytes);
    }

    public static byte[] b64d(String b64) {
        return Base64.getDecoder().decode(b64);
    }

    public static String hex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) sb.append(String.format("%02x", b));
        return sb.toString();
    }

    private static byte[] hmac(byte[] key, byte[] msg) {
        try {
            Mac mac = Mac.getInstance(HMAC_ALG);
            mac.init(new SecretKeySpec(key, HMAC_ALG));
            return mac.doFinal(msg);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HMAC failure", e);
        }
    }

    private static byte[] concat(String prefix, byte[] tail) {
        byte[] p = prefix.getBytes(StandardCharsets.UTF_8);
        byte[] out = new byte[p.length + tail.length];
        System.arraycopy(p, 0, out, 0, p.length);
        System.arraycopy(tail, 0, out, p.length, tail.length);
        return out;
    }

    private static byte[] longToBytes(long x) {
        ByteBuffer bb = ByteBuffer.allocate(8);
        bb.putLong(x);
        return bb.array();
    }
}
