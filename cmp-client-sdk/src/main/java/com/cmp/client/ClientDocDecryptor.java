package com.cmp.client;

import com.cmp.crypto.CmpDocumentCrypto;

import java.util.Base64;
import java.util.Objects;

public final class ClientDocDecryptor {

    private ClientDocDecryptor(){}

    public static byte[] decrypt(byte[] kDs, String dsId, String docId, long version, String b64) {
        Objects.requireNonNull(b64, "ciphertext b64");
        int i = b64.indexOf('.');
        if (i <= 0) throw new IllegalArgumentException("bad blob format");
        byte[] nonce = Base64.getDecoder().decode(b64.substring(0, i));
        byte[] ct = Base64.getDecoder().decode(b64.substring(i + 1));
        CmpDocumentCrypto.DocumentCiphertext obj =
                new CmpDocumentCrypto.DocumentCiphertext(nonce, ct);
        return CmpDocumentCrypto.decrypt(kDs, dsId, docId, version, obj);
    }
}
