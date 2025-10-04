package com.cmp.crypto;

import java.nio.charset.StandardCharsets;

public final class KeyWrapXor {
    public static final int KEY_LEN = 32;
    public static byte[] wrap(byte[] aggKey, String grantId, String dsId, byte[] kds){
        if (kds.length!=KEY_LEN) throw new IllegalArgumentException("k_ds must be 32 bytes");
        byte[] mask = Bytes.hmacSha256(aggKey, ("mask|"+grantId+"|"+dsId).getBytes(StandardCharsets.UTF_8));
        return Bytes.xor(kds, mask);
    }
    public static byte[] unwrap(byte[] aggKey, String grantId, String dsId, byte[] maskedKds){
        if (maskedKds.length!=KEY_LEN) throw new IllegalArgumentException("masked_kds must be 32 bytes");
        byte[] mask = Bytes.hmacSha256(aggKey, ("mask|"+grantId+"|"+dsId).getBytes(StandardCharsets.UTF_8));
        return Bytes.xor(maskedKds, mask);
    }
}