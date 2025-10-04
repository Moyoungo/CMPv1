
package com.cmp.crypto;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.Objects;

public final class CmpDocumentCrypto {
    private static final String ALG = "AES";
    private static final String CIPHER = "AES/GCM/NoPadding";
    private static final int GCM_TAG_BITS = 128;
    private static final int NONCE_LEN = 12;
    private static final SecureRandom SR = new SecureRandom();

    private CmpDocumentCrypto(){}

    public static byte[] deriveDocKey(byte[] kDs, String docId) {
        Objects.requireNonNull(kDs,"kDs"); Objects.requireNonNull(docId,"docId");
        byte[] prk = CmpKdf.hkdfExtract(null, kDs);
        return CmpKdf.hkdfExpand(prk, CmpKdf.utf8(CmpKdf.DOMAIN_DOC + docId));
    }

    public static DocumentCiphertext encrypt(byte[] kDs, String dsId, String docId, long version, byte[] plaintext){
        byte[] kDoc = deriveDocKey(kDs, docId);
        try {
            byte[] nonce = new byte[NONCE_LEN];
            SR.nextBytes(nonce);
            Cipher cipher = Cipher.getInstance(CIPHER);
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(kDoc, ALG), new GCMParameterSpec(GCM_TAG_BITS, nonce));
            cipher.updateAAD(aad(dsId, docId, version));
            byte[] ct = cipher.doFinal(plaintext);
            return new DocumentCiphertext(nonce, ct);
        } catch (GeneralSecurityException e){
            throw new IllegalStateException("AES-GCM encrypt failed", e);
        } finally { wipe(kDoc); }
    }

    public static byte[] decrypt(byte[] kDs, String dsId, String docId, long version, DocumentCiphertext ciphertext){
        byte[] kDoc = deriveDocKey(kDs, docId);
        try {
            Cipher cipher = Cipher.getInstance(CIPHER);
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(kDoc, ALG), new GCMParameterSpec(GCM_TAG_BITS, ciphertext.nonce()));
            cipher.updateAAD(aad(dsId, docId, version));
            return cipher.doFinal(ciphertext.ciphertext());
        } catch (GeneralSecurityException e){
            throw new IllegalStateException("AES-GCM decrypt failed", e);
        } finally { wipe(kDoc); }
    }

    private static byte[] aad(String dsId, String docId, long version){
        String s = "CMP|AAD|" + nonEmpty(dsId,"dsId") + "|" + nonEmpty(docId,"docId") + "|" + version;
        return s.getBytes(StandardCharsets.UTF_8);
    }
    private static String nonEmpty(String s, String name){
        if (s==null || s.isBlank()) throw new IllegalArgumentException(name+" blank");
        return s;
    }
    private static void wipe(byte[] b){ if (b!=null) Arrays.fill(b,(byte)0); }

    public static final class DocumentCiphertext {
        private final byte[] nonce; private final byte[] ciphertext;
        public DocumentCiphertext(byte[] nonce, byte[] ciphertext){
            this.nonce = Objects.requireNonNull(nonce,"nonce");
            this.ciphertext = Objects.requireNonNull(ciphertext,"ciphertext");
            if (nonce.length!=NONCE_LEN) throw new IllegalArgumentException("nonce length must be 12B");
            if (ciphertext.length<16) throw new IllegalArgumentException("ciphertext too short");
        }
        public byte[] nonce(){ return Arrays.copyOf(nonce, nonce.length); }
        public byte[] ciphertext(){ return Arrays.copyOf(ciphertext, ciphertext.length); }
        public String toBase64(){
            return Base64.getEncoder().encodeToString(nonce) + "." + Base64.getEncoder().encodeToString(ciphertext);
        }
        public static DocumentCiphertext fromBase64(String s){
            int i = s.indexOf('.'); if (i<=0) throw new IllegalArgumentException("bad format");
            byte[] n = Base64.getDecoder().decode(s.substring(0,i));
            byte[] c = Base64.getDecoder().decode(s.substring(i+1));
            return new DocumentCiphertext(n,c);
        }
    }
}
