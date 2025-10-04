package com.cmp.index;

import com.cmp.crypto.CmpKdf;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.util.Base64;
import java.util.stream.Collectors;

/**
 * 简单 JSONL 索引：{indexRoot}/postings/{dsId}.jsonl
 * 每行：{"trapdoorB64":"...","payloadB64":"...","seq":1,"vStart":10,"vEnd":10}
 *
 * 搜索接口：按 (dsId, trapdoorB64, version, ctKey) 命中并在线解码出 docId，
 * 再通过 TombstoneStore 过滤（若 tombVersion <= version，则剔除）。
 */
public final class FileIndexStore {

    private final Path root;
    private final ObjectMapper M = new ObjectMapper();
    private final TombstoneStore tombstoneStore;

    public FileIndexStore(Path indexRoot, TombstoneStore tombstoneStore) throws Exception {
        this.root = indexRoot.resolve("postings");
        this.tombstoneStore = tombstoneStore;
        Files.createDirectories(this.root);
    }

    public synchronized void appendPostings(String dsId, List<JsonNode> postings) throws Exception {
        Path f = root.resolve(safe(dsId) + ".jsonl");
        Files.createDirectories(f.getParent());
        var sb = new StringBuilder();
        for (JsonNode p : postings) sb.append(p.toString()).append('\n');
        Files.writeString(f, sb.toString(), StandardCharsets.UTF_8,
                StandardOpenOption.CREATE, StandardOpenOption.APPEND, StandardOpenOption.WRITE);
    }

    /**
     * 关键搜索接口：由 SearchByTrapdoorController 调用。
     */
    public List<String> searchDocIdsWithCt(String dsId, String trapdoorB64, int version, byte[] ctKey) {
        try {
            Path f = root.resolve(safe(dsId) + ".jsonl");
            if (!Files.exists(f)) return List.of();

            List<String> out = new ArrayList<>();
            var lines = Files.readAllLines(f, StandardCharsets.UTF_8);

            for (String line : lines) {
                if (line.isBlank()) continue;
                JsonNode p = M.readTree(line);
                if (!trapdoorB64.equals(p.path("trapdoorB64").asText())) continue;

                int vStart = p.path("vStart").asInt(Integer.MIN_VALUE);
                int vEnd   = p.path("vEnd").asInt(Integer.MAX_VALUE);
                // 版本裁剪：当 version 落在 [vStart..vEnd] 时命中（你的状态入库按 vStart=vEnd=i）
                if (version < vStart || version > vEnd) continue;

                long seq = p.path("seq").asLong(-1L);
                byte[] masked = Base64.getDecoder().decode(p.path("payloadB64").asText());
                byte[] docBytes = CmpKdf.xorMaskWithCt(ctKey, seq, masked);
                String docId = new String(docBytes, StandardCharsets.UTF_8);

                // 坟碑过滤：若该 doc 的 tombVersion <= version 则剔除
                if (tombstoneStore != null && tombstoneStore.isTombstoned(dsId, docId, version)) {
                    continue;
                }
                out.add(docId);
            }
            // 去重
            return out.stream().distinct().collect(Collectors.toList());
        } catch (Exception e) {
            return List.of();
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
