package com.cmp.agent;

import com.cmp.crypto.CmpDocumentCrypto;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;
import java.util.Objects;

public final class DsBlobWriter {
    private final Path root;
    public DsBlobWriter(Path blobRoot) throws Exception {
        this.root = blobRoot.toAbsolutePath();
        Files.createDirectories(this.root);
    }
    public void put(byte[] kDs, String dsId, String docId, long version, byte[] plaintext) throws Exception {
        Objects.requireNonNull(kDs); Objects.requireNonNull(dsId); Objects.requireNonNull(docId); Objects.requireNonNull(plaintext);
        var dc = CmpDocumentCrypto.encrypt(kDs, dsId, docId, version, plaintext);
        String out = Base64.getEncoder().encodeToString(dc.nonce()) + "." + Base64.getEncoder().encodeToString(dc.ciphertext());
        Path p = root.resolve(dsId).resolve(docId).resolve(Long.toString(version) + ".b64");
        Files.createDirectories(p.getParent());
        Files.writeString(p, out, StandardCharsets.UTF_8);
    }
}
