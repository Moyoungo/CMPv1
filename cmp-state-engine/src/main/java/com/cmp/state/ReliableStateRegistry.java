package com.cmp.state;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

import static java.nio.file.StandardOpenOption.*;

/**
 * 可靠状态库（Windows 安全版）：
 * - 使用独立的 lock 文件做独占锁；避免“占用目标文件句柄时替换文件”导致的 AccessDenied。
 * - WAL（.wal.tmp/.wal.done）+ 幂等重放 + 崩溃恢复
 * - 不降级：已非空 SK 不可改回 null；版本键 (dsId,version) 幂等
 * - 前沿：
 *     b  = max{i | SK_i != null}
 *     v* = (存在 ST_{b+1} ? b+1 : b)
 */
public class ReliableStateRegistry {

    // ---- 行结构 ----
    public static final class StateRow {
        public final String dsId;
        public final int version;
        public final String stB64; // 允许为 null
        public final String skB64; // 允许为 null（断点/未知）
        public final String ts;

        public StateRow(String dsId, int version, String stB64, String skB64, String ts) {
            this.dsId = dsId; this.version = version; this.stB64 = stB64; this.skB64 = skB64; this.ts = ts;
        }
    }

    public static final class AdvanceResult {
        public final int frontier;            // b
        public final int frontierInclusive;   // v*
        public AdvanceResult(int b, int vincl) { this.frontier=b; this.frontierInclusive=vincl; }
    }

    private final Path rootDir;
    private final Path statesFile;
    private final Path walDir;
    private final Path lockFile;              // 独立锁文件（仅用来加锁）
    private final ObjectMapper om = new ObjectMapper();

    // 内存镜像：dsId -> (version -> row)
    private final Map<String, NavigableMap<Integer, StateRow>> table = new ConcurrentHashMap<>();

    public ReliableStateRegistry(Path rootDir) {
        this.rootDir = rootDir;
        this.statesFile = rootDir.resolve("states.ndjson");
        this.walDir = rootDir.resolve("wal");
        this.lockFile = rootDir.resolve("states.lock");
        try {
            Files.createDirectories(rootDir);
            Files.createDirectories(walDir);
            if (!Files.exists(statesFile)) Files.createFile(statesFile);
            if (!Files.exists(lockFile))   Files.createFile(lockFile);
            loadAll();           // 启动加载
            recoverUnfinished(); // 重放 WAL
        } catch (IOException e) {
            throw new RuntimeException("init ReliableStateRegistry failed: " + rootDir, e);
        }
    }

    // -------------------- API --------------------

    /**
     * 当 ST_{vNext} 生成时调用；登记 ST_{vNext}，并把上一跳 SK_{vNext-1} 设为给定值（可为 null 表示断点）。
     * 幂等/不降级规则见 upsertState。
     */
    public synchronized AdvanceResult advance(String dsId, int vNext, String stNextB64, String skPrevOrNull) {
        // 1) 写 WAL.tmp
        String tx = UUID.randomUUID().toString();
        Path walTmp  = walDir.resolve(tx + ".wal.tmp");
        Path walDone = walDir.resolve(tx + ".wal.done");
        writeWal(walTmp, dsId, vNext, stNextB64, skPrevOrNull);

        // 2) 在独占锁内应用更改并落盘
        lockAndApply(dsId, vNext, stNextB64, skPrevOrNull);

        // 3) 标记完成
        markDone(walTmp, walDone);
        return new AdvanceResult(frontier(dsId), frontierInclusive(dsId));
    }

    /** 不包含前沿：最后一个 SK_i != null 的 i */
    public synchronized int frontier(String dsId) {
        NavigableMap<Integer, StateRow> m = table.getOrDefault(dsId, new TreeMap<>());
        int best = -1;
        for (var e : m.entrySet()) if (e.getValue().skB64 != null) best = Math.max(best, e.getKey());
        return best < 0 ? Integer.MAX_VALUE : best;
    }

    /** 包含前沿：若 ST_{b+1} 存在则 b+1，否则 b */
    public synchronized int frontierInclusive(String dsId) {
        NavigableMap<Integer, StateRow> m = table.getOrDefault(dsId, new TreeMap<>());
        if (m.isEmpty()) return Integer.MAX_VALUE;
        int b = -1;
        for (var e : m.entrySet()) if (e.getValue().skB64 != null) b = Math.max(b, e.getKey());
        if (b < 0) return Integer.MAX_VALUE;
        return m.containsKey(b + 1) ? (b + 1) : b;
    }

    /** 读某行（调试/接口用） */
    public synchronized Optional<StateRow> get(String dsId, int version) {
        var m = table.getOrDefault(dsId, new TreeMap<>());
        return Optional.ofNullable(m.get(version));
    }

    // ---------------- 内部：应用/校验/持久化 ----------------

    /** 在独占锁内应用一次 advance 并原子替换 states.ndjson（Windows 安全） */
    private void lockAndApply(String dsId, int vNext, String stNextB64, String skPrevOrNull) {
        try (FileChannel lockCh = FileChannel.open(lockFile, WRITE)) {
            try (var ignored = lockCh.lock()) {
                // 1) 更新内存表
                upsertState(dsId, vNext, stNextB64, null);           // 登记 ST_{vNext}
                int vPrev = vNext - 1;
                if (vPrev >= 0) upsertState(dsId, vPrev, null, skPrevOrNull); // 写 SK_{vNext-1}

                // 2) 写临时文件并原子替换（注意：目标文件此时未被进程占用，Windows 允许替换）
                rewriteStatesFile();
            }
        } catch (IOException e) {
            throw new RuntimeException("advance(lock) failed", e);
        }
    }

    /** 幂等 + 不降级规则的 upsert */
    private void upsertState(String dsId, int v, String stMayNull, String skMayNull) {
        NavigableMap<Integer, StateRow> m = table.computeIfAbsent(dsId, k -> new TreeMap<>());
        StateRow old = m.get(v);
        String now = Instant.now().toString();

        String st = (old == null || old.stB64 == null) ? stMayNull : old.stB64;
        String sk = (old == null || old.skB64 == null) ? skMayNull : old.skB64;

        // ST 不允许改成不同值（除非旧值为 null）
        if (old != null && old.stB64 != null && stMayNull != null && !Objects.equals(old.stB64, stMayNull)) {
            throw new IllegalStateException("ST mismatch for (" + dsId + "," + v + ")");
        }
        // SK 不允许降级为 null，也不允许与既有非空值不同
        if (old != null && old.skB64 != null) {
            if (skMayNull == null) return; // 忽略降级写
            if (!Objects.equals(old.skB64, skMayNull)) {
                throw new IllegalStateException("SK already set for (" + dsId + "," + v + ")");
            }
        }
        StateRow nw = new StateRow(dsId, v, st, sk, now);
        m.put(v, nw);
    }

    /** 把内存镜像全量写到临时文件，再原子替换目标文件（避免 Windows 句柄占用问题） */
    private void rewriteStatesFile() throws IOException {
        Path tmp = rootDir.resolve("states.ndjson.tmp");
        try (FileChannel out = FileChannel.open(tmp, CREATE, WRITE, TRUNCATE_EXISTING, SYNC)) {
            for (var e : table.entrySet()) {
                for (var r : e.getValue().values()) {
                    ObjectNode n = om.createObjectNode();
                    n.put("dsId", r.dsId);
                    n.put("version", r.version);
                    if (r.stB64 == null) n.putNull("stB64"); else n.put("stB64", r.stB64);
                    if (r.skB64 == null) n.putNull("skB64"); else n.put("skB64", r.skB64);
                    n.put("ts", r.ts);
                    byte[] b = (n.toString() + "\n").getBytes(StandardCharsets.UTF_8);
                    out.write(ByteBuffer.wrap(b));
                }
            }
            out.force(true);
        }
        Files.move(tmp, statesFile, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
    }

    // ---------------- WAL / 恢复 ----------------

    private void writeWal(Path walTmp, String dsId, int vNext, String stNextB64, String skPrevOrNull) {
        try {
            ObjectNode n = om.createObjectNode();
            n.put("op", "advance");
            n.put("dsId", dsId);
            n.put("vNext", vNext);
            if (stNextB64 == null) n.putNull("stNextB64"); else n.put("stNextB64", stNextB64);
            if (skPrevOrNull == null) n.putNull("skPrevB64"); else n.put("skPrevB64", skPrevOrNull);
            n.put("createdAt", Instant.now().toString());
            byte[] bytes = (n.toString() + "\n").getBytes(StandardCharsets.UTF_8);
            try (FileChannel ch = FileChannel.open(walTmp, CREATE, WRITE, TRUNCATE_EXISTING, SYNC)) {
                ch.write(ByteBuffer.wrap(bytes));
                ch.force(true);
            }
        } catch (IOException e) {
            throw new RuntimeException("write wal failed: " + walTmp, e);
        }
    }

    private void markDone(Path walTmp, Path walDone) {
        try {
            Files.writeString(walDone, "OK " + Instant.now(), StandardCharsets.UTF_8,
                    CREATE, WRITE, TRUNCATE_EXISTING);
            Files.deleteIfExists(walTmp);
        } catch (IOException ignore) {}
    }

    private void recoverUnfinished() throws IOException {
        try (DirectoryStream<Path> ds = Files.newDirectoryStream(walDir, "*.wal.tmp")) {
            for (Path tmp : ds) {
                try {
                    String s = Files.readString(tmp, StandardCharsets.UTF_8).trim();
                    if (s.isEmpty()) continue;
                    var n = (ObjectNode) om.readTree(s);
                    if (!"advance".equals(n.path("op").asText())) continue;
                    String dsId = n.path("dsId").asText();
                    int vNext = n.path("vNext").asInt();
                    String stNext = n.path("stNextB64").isNull() ? null : n.path("stNextB64").asText(null);
                    String skPrev = n.path("skPrevB64").isNull() ? null : n.path("skPrevB64").asText(null);

                    // 注意：恢复时不要再写新的 WAL，直接应用
                    lockAndApply(dsId, vNext, stNext, skPrev);
                } catch (Exception ignore) {}
                Path done = walDir.resolve(tmp.getFileName().toString().replace(".wal.tmp", ".wal.done"));
                markDone(tmp, done);
            }
        }
    }

    private void loadAll() throws IOException {
        List<String> lines = Files.readAllLines(statesFile, StandardCharsets.UTF_8);
        for (String line : lines) {
            if (line == null || line.isBlank()) continue;
            try {
                var n = (ObjectNode) om.readTree(line);
                String dsId = n.path("dsId").asText();
                int version = n.path("version").asInt();
                String st = n.path("stB64").isNull() ? null : n.path("stB64").asText(null);
                String sk = n.path("skB64").isNull() ? null : n.path("skB64").asText(null);
                upsertState(dsId, version, st, sk);
            } catch (Exception ignore) {}
        }
    }
}
