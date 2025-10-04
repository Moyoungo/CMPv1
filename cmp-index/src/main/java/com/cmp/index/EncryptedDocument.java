package com.cmp.index;
public record EncryptedDocument(String docId, byte[] ciphertext) {}