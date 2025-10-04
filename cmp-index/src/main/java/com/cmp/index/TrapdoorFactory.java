package com.cmp.index;

import com.cmp.crypto.CmpKdf;

import java.util.Base64;
import java.util.Objects;

/**
 * 统一陷门与 CT 的派生（全部走 CmpKdf 域分离）。
 */
public final class TrapdoorFactory {

    private TrapdoorFactory(){}

    /** K_w = HMAC(K_ds, "CMP|KW|"|w) */
    public static byte[] keywordKey(byte[] kds, String keyword){
        Objects.requireNonNull(kds, "kds"); Objects.requireNonNull(keyword, "keyword");
        return CmpKdf.deriveKeywordKey(kds, keyword);
    }

    /** TD_{w,i} = HMAC(K_w, "CMP|TD|"|ST_i) */
    public static byte[] trapdoor(byte[] kds, String keyword, byte[] state){
        return CmpKdf.deriveTrapdoor(keywordKey(kds, keyword), state);
    }

    public static String trapdoorB64(byte[] kds, String keyword, byte[] state){
        return Base64.getEncoder().encodeToString(trapdoor(kds, keyword, state));
    }

    /** CT_{w,i} = HMAC(K_w, "CMP|CT|"|ST_i) */
    public static byte[] ct(byte[] kds, String keyword, byte[] state){
        return CmpKdf.deriveCt(keywordKey(kds, keyword), state);
    }

    public static String ctB64(byte[] kds, String keyword, byte[] state){
        return Base64.getEncoder().encodeToString(ct(kds, keyword, state));
    }
}
