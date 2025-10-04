package com.cmp.index;

import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * 坟碑存储：记录 {dsId, docId} 在某个 version 起被删除（或废止）。
 * 规则：若 tombVersion <= queryVersion，则该 doc 在该视角下应被过滤掉。
 *
 * 存储：{indexRoot}/tombstones/{dsId}.tsv  （格式：docId \t version \n）
 * 读取：启动时懒加载；添加：append 并更新内存 Map（docId -> maxVersion）。
 */
public final class TombstoneStore {

    private final Path root;
    private final Map<String, Map<String, Integer>> cache = new ConcurrentHashMap<>();
    // cache: dsId -> (docId -> max tombVersion)

    public TombstoneStore(Path indexRoot) throws Exception {
        this.root = indexRoot.resolve("tombstones");
        Files.createDirectories(this.root);
    }

    public synchronized void add(String dsId, String docId, int version) throws Exception {
        Map<String, Integer> m = cache.computeIfAbsent(dsId, k -> new ConcurrentHashMap<>());
        m.merge(docId, version, Math::max);
        Path f = root.resolve(safe(dsId) + ".tsv");
        Files.createDirectories(f.getParent());
        String line = docId + "\t" + version + "\n";
        Files.writeString(f, line, StandardCharsets.UTF_8,
                StandardOpenOption.CREATE, StandardOpenOption.APPEND, StandardOpenOption.WRITE);
    }

    public boolean isTombstoned(String dsId, String docId, int queryVersion) throws Exception {
        Map<String, Integer> m = cache.computeIfAbsent(dsId, this::load);
        Integer v = m.get(docId);
        return v != null && v <= queryVersion;
    }

    private Map<String, Integer> load(String dsId) {
        Map<String, Integer> m = new ConcurrentHashMap<>();
        Path f = root.resolve(safe(dsId) + ".tsv");
        if (Files.exists(f)) {
            try {
                for (String line : Files.readAllLines(f, StandardCharsets.UTF_8)) {
                    if (line.isBlank()) continue;
                    String[] parts = line.split("\t");
                    if (parts.length >= 2) {
                        String docId = parts[0];
                        int v = Integer.parseInt(parts[1]);
                        m.merge(docId, v, Math::max);
                    }
                }
            } catch (Exception ignore) {}
        }
        return m;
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
