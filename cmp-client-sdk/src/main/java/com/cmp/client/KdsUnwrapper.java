package com.cmp.client;

import com.cmp.crypto.Bytes;
import com.cmp.crypto.KeyWrapXor;

public final class KdsUnwrapper {
    public static byte[] unwrap(String aggKeyB64, String grantId, String dsId, String maskedKdsB64) {
        byte[] agg = java.util.Base64.getDecoder().decode(aggKeyB64);
        byte[] masked = java.util.Base64.getDecoder().decode(maskedKdsB64);
        return KeyWrapXor.unwrap(agg, grantId, dsId, masked);
    }
}