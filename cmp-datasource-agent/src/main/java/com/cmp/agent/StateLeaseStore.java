package com.cmp.agent;

import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.time.Instant;
import java.util.Base64;
import java.util.Objects;
import java.util.Properties;

/**
 * 本地“状态租约”：
 *  - openLease(dsId, ST_i, i)   : 开启第 i 次更新的状态
 *  - getOpenLease(dsId)         : 读取当前打开的租约（没有或已关闭则抛错）
 *  - closeLease(dsId, ST_{i+1}, publishedSk, isBreak) : 关闭租约并记录前滚/断点信息
 *
 * 租约文件格式：{leaseRoot}/lease-{safe(dsId)}.properties
 * 原子写入：先写 .tmp 后 ATOMIC_MOVE；文件数据使用 SYNC 刷盘。
 */
public final class StateLeaseStore {

    public static final class Lease {
        public final String dsId;
        public final int version;         // i
        public final byte[] state;        // ST_i
        public final long openedAt;       // epoch millis
        public final boolean open;        // true 表示可写入（ingest 必须在 open=true 时进行）

        // 仅在 close 后可用：
        public final byte[] nextStart;    // ST_{i+1}（可为 null：例如只关账，不前滚）
        public final byte[] publishedSk;  // SK_i（可为 null：人为断点）
        public final boolean isBreak;     // 是否断点（对客户端隐藏 SK_i）
        public final long closedAt;       // epoch millis（0 表示未关闭）

        private Lease(String dsId, int version, byte[] state, long openedAt, boolean open,
                      byte[] nextStart, byte[] publishedSk, boolean isBreak, long closedAt) {
            this.dsId = dsId; this.version = version; this.state = state;
            this.openedAt = openedAt; this.open = open;
            this.nextStart = nextStart; this.publishedSk = publishedSk;
            this.isBreak = isBreak; this.closedAt = closedAt;
        }
    }

    private final Path root;

    public StateLeaseStore(Path leaseRoot) throws IOException {
        this.root = leaseRoot.toAbsolutePath();
        Files.createDirectories(this.root);
    }

    public synchronized Lease openLease(String dsId, byte[] st_i, int version) throws IOException {
        Objects.requireNonNull(dsId); Objects.requireNonNull(st_i);
        if (version < 0) throw new IllegalArgumentException("version < 0");
        Path p = leasePath(dsId);
        if (Files.exists(p)) {
            Lease old = read(p);
            if (old.open) throw new IllegalStateException("lease is already open for dsId=" + dsId + " v=" + old.version);
        }
        Properties props = new Properties();
        props.setProperty("dsId", dsId);
        props.setProperty("version", Integer.toString(version));
        props.setProperty("stateB64", Base64.getEncoder().encodeToString(st_i));
        props.setProperty("openedAt", Long.toString(Instant.now().toEpochMilli()));
        props.setProperty("open", "true");
        // 清空关闭字段
        props.setProperty("closedAt", "0");
        props.setProperty("nextStartB64", "");
        props.setProperty("publishedSkB64", "");
        props.setProperty("isBreak", "false");
        writeAtomic(p, props);
        return read(p);
    }

    public synchronized Lease getOpenLease(String dsId) throws IOException {
        Path p = leasePath(dsId);
        if (!Files.exists(p)) throw new IllegalStateException("no lease file for dsId=" + dsId);
        Lease l = read(p);
        if (!l.open) throw new IllegalStateException("lease is not open for dsId=" + dsId + " v=" + l.version);
        return l;
    }

    public synchronized Lease closeLease(String dsId, byte[] nextStart, byte[] publishedSk, boolean isBreak) throws IOException {
        Path p = leasePath(dsId);
        if (!Files.exists(p)) throw new IllegalStateException("no lease file for dsId=" + dsId);
        Lease cur = read(p);
        if (!cur.open) throw new IllegalStateException("lease already closed for dsId=" + dsId + " v=" + cur.version);

        Properties props = new Properties();
        props.setProperty("dsId", cur.dsId);
        props.setProperty("version", Integer.toString(cur.version));
        props.setProperty("stateB64", Base64.getEncoder().encodeToString(cur.state));
        props.setProperty("openedAt", Long.toString(cur.openedAt));
        props.setProperty("open", "false"); // 关账
        props.setProperty("closedAt", Long.toString(Instant.now().toEpochMilli()));
        props.setProperty("nextStartB64", nextStart == null ? "" : Base64.getEncoder().encodeToString(nextStart));
        props.setProperty("publishedSkB64", publishedSk == null ? "" : Base64.getEncoder().encodeToString(publishedSk));
        props.setProperty("isBreak", Boolean.toString(isBreak));
        writeAtomic(p, props);
        return read(p);
    }

    // ---------------- internal ----------------

    private Lease read(Path p) throws IOException {
        Properties props = new Properties();
        try (var in = Files.newInputStream(p, StandardOpenOption.READ)) { props.load(in); }
        String dsId = props.getProperty("dsId");
        int version = Integer.parseInt(props.getProperty("version","-1"));
        byte[] state = b64(props.getProperty("stateB64",""));
        long openedAt = Long.parseLong(props.getProperty("openedAt","0"));
        boolean open = Boolean.parseBoolean(props.getProperty("open","false"));
        long closedAt = Long.parseLong(props.getProperty("closedAt","0"));
        byte[] nextStart = b64(props.getProperty("nextStartB64",""));
        byte[] publishedSk = b64(props.getProperty("publishedSkB64",""));
        boolean isBreak = Boolean.parseBoolean(props.getProperty("isBreak","false"));
        return new Lease(dsId, version, state, openedAt, open, nextStart, publishedSk, isBreak, closedAt);
    }

    private static byte[] b64(String s) {
        if (s == null || s.isBlank()) return null;
        return Base64.getDecoder().decode(s);
    }

    private Path leasePath(String dsId) {
        return root.resolve("lease-" + safe(dsId) + ".properties");
    }

    private static String safe(String s){
        StringBuilder sb = new StringBuilder(s.length());
        for (char c: s.toCharArray()){
            if (Character.isLetterOrDigit(c) || c=='_'||c=='-') sb.append(c);
            else sb.append('_');
        }
        return sb.toString();
    }

    private static void writeAtomic(Path target, Properties props) throws IOException {
        Path dir = target.getParent();
        Files.createDirectories(dir);
        Path tmp = dir.resolve(target.getFileName().toString() + ".tmp");
        // 先写 tmp，并刷盘
        try (var out = FileChannel.open(tmp, StandardOpenOption.CREATE, StandardOpenOption.TRUNCATE_EXISTING, StandardOpenOption.WRITE, StandardOpenOption.SYNC)) {
            var bytes = new byte[0];
            try (var baos = new java.io.ByteArrayOutputStream()){
                props.store(baos, "state lease");
                bytes = baos.toByteArray();
            }
            out.write(java.nio.ByteBuffer.wrap(bytes));
            out.force(true);
        }
        // 原子 move 覆盖
        try {
            Files.move(tmp, target, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        } catch (AtomicMoveNotSupportedException e){
            Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING);
        }
    }
}
