package com.cmp.state;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;

final class StateEngineUtil {

    static final int LEN = 32;
    static void require(boolean cond, String msg){
        if (!cond) throw new IllegalArgumentException(msg);
    }
    static byte[] hmac(byte[] key, byte[] msg){
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            return mac.doFinal(msg);
        } catch (GeneralSecurityException e) { throw new RuntimeException(e); }
    }
    static byte[] concat(byte[]... parts){
        int total = 0; for (byte[] p: parts) total += p.length;
        ByteBuffer buf = ByteBuffer.allocate(total);
        for (byte[] p: parts) buf.put(p);
        return buf.array();
    }
    static byte[] i2b(int i){ return ByteBuffer.allocate(4).putInt(i).array(); }
    static byte[] tag(String s){ return s.getBytes(StandardCharsets.UTF_8); }
    static void checkInputs(String dsId, int i, byte[] a, byte[] b, byte[] k){
        require(dsId!=null && !dsId.isEmpty(), "dsId empty");
        require(i>=0, "version < 0");
        require(a!=null && a.length==LEN, "state length != 32");
        require(b!=null && b.length==LEN, "state/sk length != 32");
        require(k!=null && k.length==LEN, "k_ds length != 32");
    }
}