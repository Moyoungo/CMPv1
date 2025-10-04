package com.cmp.index;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;

/**
 * 基于文件的 UT 桶存储：
 *   根目录/
 *     ds-<dsId>/
 *       bkt-<utHex>.ndjson    // 每行: {"l":"...","d":"..."}
 */
public class FileBucketIndexStore implements BucketIndexStore {

    private static final ObjectMapper M = new ObjectMapper();
    private final Path root;

    public FileBucketIndexStore(String rootDir) {
        this.root = Paths.get(rootDir).toAbsolutePath();
    }

    private Path dsDir(String dsId) {
        return root.resolve("ds-" + dsId);
    }

    private Path bucketFile(String dsId, String utHex) {
        return dsDir(dsId).resolve("bkt-" + utHex + ".ndjson");
    }

    @Override
    public void appendBatch(String dsId, String utB64, List<Entry> entries) {
        Objects.requireNonNull(dsId, "dsId");
        Objects.requireNonNull(utB64, "utB64");
        Objects.requireNonNull(entries, "entries");
        try {
            Files.createDirectories(dsDir(dsId));
            String utHex = BucketKeyDerivation.hex(BucketKeyDerivation.b64d(utB64));
            Path file = bucketFile(dsId, utHex);

            try (java.nio.channels.FileChannel ch = java.nio.channels.FileChannel.open(
                    file,
                    StandardOpenOption.CREATE,
                    StandardOpenOption.WRITE,
                    StandardOpenOption.APPEND)) {

                try (java.nio.channels.FileLock ignored = ch.lock()) {
                    try (OutputStream os = java.nio.channels.Channels.newOutputStream(ch);
                         BufferedWriter w = new BufferedWriter(new OutputStreamWriter(os, StandardCharsets.UTF_8))) {

                        for (Entry e : entries) {
                            ObjectNode n = M.createObjectNode();
                            n.put("l", e.lB64);
                            n.put("d", e.dB64);
                            w.write(M.writeValueAsString(n));
                            w.write('\n');
                        }
                        w.flush();
                    }
                }
            }
        } catch (IOException e) {
            throw new UncheckedIOException("appendBatch failed", e);
        }
    }

    @Override
    public List<Entry> scanBucket(String dsId, String utB64) {
        String utHex = BucketKeyDerivation.hex(BucketKeyDerivation.b64d(utB64));
        Path f = bucketFile(dsId, utHex);
        if (!Files.exists(f)) return Collections.emptyList();

        List<Entry> out = new ArrayList<>();
        try (BufferedReader r = Files.newBufferedReader(f, StandardCharsets.UTF_8)) {
            String line;
            while ((line = r.readLine()) != null) {
                if (line.isEmpty()) continue;
                ObjectNode n = (ObjectNode) M.readTree(line);
                out.add(new Entry(n.get("l").asText(), n.get("d").asText()));
            }
        } catch (IOException e) {
            throw new UncheckedIOException("scanBucket failed", e);
        }
        return out;
    }

    @Override
    public Map<String, Object> stats() {
        Map<String, Object> m = new LinkedHashMap<>();
        long files = 0, bytes = 0;
        try {
            if (Files.exists(root)) {
                try (var s = Files.walk(root)) {
                    for (Path p : (Iterable<Path>) s::iterator) {
                        if (Files.isRegularFile(p) && p.getFileName().toString().startsWith("bkt-")) {
                            files++;
                            bytes += Files.size(p);
                        }
                    }
                }
            }
        } catch (IOException ignore) {}
        m.put("root", root.toString());
        m.put("files", files);
        m.put("bytes", bytes);
        return m;
    }

    @Override
    public void close() { /* no-op */ }
}
