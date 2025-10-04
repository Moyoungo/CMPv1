package com.cmp.cloud.service;

import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.Objects;




public final class SeqAllocator {

    private final Path seqRoot;

    public SeqAllocator(Path indexRoot) throws Exception {
        this.seqRoot = indexRoot.resolve("seq");
        Files.createDirectories(this.seqRoot);
    }

    public long next(String dsId, String trapdoorB64) throws Exception {
        Objects.requireNonNull(dsId); Objects.requireNonNull(trapdoorB64);
        Path f = seqRoot.resolve(safe(dsId)).resolve(safe(trapdoorB64) + ".seq");
        Files.createDirectories(f.getParent());
        try (FileChannel ch = FileChannel.open(f,
                StandardOpenOption.CREATE, StandardOpenOption.READ, StandardOpenOption.WRITE)){
            try (var lock = ch.lock()) {
                long cur = 0L;
                long size = ch.size();
                if (size > 0) {
                    ByteBuffer buf = ByteBuffer.allocate((int)size);
                    ch.read(buf, 0L);
                    buf.flip();
                    String s = StandardCharsets.UTF_8.decode(buf).toString().trim();
                    if (!s.isBlank()) cur = Long.parseLong(s);
                }
                long nxt = cur + 1;
                byte[] bytes = Long.toString(nxt).getBytes(StandardCharsets.UTF_8);
                ch.truncate(0L);
                ch.write(ByteBuffer.wrap(bytes), 0L);
                ch.force(true);
                return nxt;
            }
        }
    }

    private static String safe(String s){
        StringBuilder sb = new StringBuilder(s.length());
        for (char c: s.toCharArray()){
            if (Character.isLetterOrDigit(c) || c=='_'||c=='-') sb.append(c);
            else sb.append('_');
        }
        return sb.toString();
    }
}
