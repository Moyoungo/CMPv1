package com.cmp.cloud.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.Objects;








@Service
public class StateStore {

    private static final ObjectMapper M = new ObjectMapper();
    private final Path root;

    public StateStore(@Value("${cmp.state.root:./data/state}") String stateRoot) throws Exception {
        this.root = Paths.get(stateRoot).toAbsolutePath().normalize();
        Files.createDirectories(this.root);
    }

    /* ---------- 公开 API ---------- */


    public synchronized Result publishMonotonic(String dsId, int version,
                                                String skB64, String nextStartB64, boolean isBreak) throws Exception {
        Objects.requireNonNull(dsId, "dsId");
        if (version < 0) throw new IllegalArgumentException("version<0");

        Path data = dataFile(dsId);
        Path meta = metaFile(dsId);
        Files.createDirectories(data.getParent());

        Meta head = readMeta(meta);

        if (head.lastVersion > version) {
            throw new Conflict("version regression: last=" + head.lastVersion + ", new=" + version);
        }




        ObjectNode line = JsonNodeFactory.instance.objectNode();
        line.put("version", version);
        if (isBlank(skB64)) line.putNull("skB64"); else line.put("skB64", skB64);
        if (isBlank(nextStartB64)) line.putNull("nextStartB64"); else line.put("nextStartB64", nextStartB64);
        line.put("break", isBreak);
        line.put("ts", System.currentTimeMillis());

        String row = line.toString();
        String h = sha256Hex(row.getBytes(StandardCharsets.UTF_8));


        if (head.lastVersion == version) {
            if (h.equals(head.lastHash)) {
                return Result.idempotent();
            } else {
                throw new Conflict("same version but different content");
            }
        }


        Files.writeString(data, row + "\n", StandardCharsets.UTF_8,
                StandardOpenOption.CREATE, StandardOpenOption.APPEND, StandardOpenOption.WRITE);

        // 更新 meta
        writeMeta(meta, new Meta(version, h));
        return Result.ok(version);
    }


    public Sk findSk(String dsId, int version) throws Exception {
        Path f = dataFile(dsId);
        if (!Files.exists(f)) return null;
        Sk hit = null;
        for (String line : Files.readAllLines(f, StandardCharsets.UTF_8)) {
            if (line.isBlank()) continue;
            JsonNode n = M.readTree(line);
            if (n.path("version").asInt(-1) != version) continue;
            String sk = n.hasNonNull("skB64") ? n.get("skB64").asText() : null;
            boolean brk = n.path("break").asBoolean(false);
            hit = new Sk(sk, brk);
        }
        return hit;
    }

    /* ---------- 数据模型/异常 ---------- */

    public static final class Sk {
        public final String skB64; public final boolean brk;
        public Sk(String skB64, boolean brk){ this.skB64=skB64; this.brk=brk; }
    }
    public static final class Result {
        public final boolean ok; public final boolean idempotent; public final int lastVersion;
        private Result(boolean ok, boolean idempotent, int lastVersion){ this.ok=ok; this.idempotent=idempotent; this.lastVersion=lastVersion; }
        public static Result ok(int v){ return new Result(true,false,v); }
        public static Result idempotent(){ return new Result(true,true,-1); }
    }
    public static final class Conflict extends RuntimeException {
        public Conflict(String m){ super(m); }
    }



    private static final class Meta {
        final int lastVersion; final String lastHash;
        Meta(int v, String h){ this.lastVersion=v; this.lastHash=h; }
    }

    private Meta readMeta(Path meta) throws Exception {
        if (!Files.exists(meta)) return new Meta(-1, "");
        JsonNode n = M.readTree(Files.readString(meta, StandardCharsets.UTF_8));
        return new Meta(n.path("lastVersion").asInt(-1), n.path("lastHash").asText(""));
    }

    private void writeMeta(Path meta, Meta m) throws Exception {
        ObjectNode j = JsonNodeFactory.instance.objectNode();
        j.put("lastVersion", m.lastVersion);
        j.put("lastHash", m.lastHash==null? "" : m.lastHash);
        Files.writeString(meta, j.toString(), StandardCharsets.UTF_8, StandardOpenOption.CREATE, StandardOpenOption.TRUNCATE_EXISTING);
    }

    /* ---------- util ---------- */

    private Path dataFile(String dsId){ return root.resolve(safe(dsId)+".jsonl"); }
    private Path metaFile(String dsId){ return root.resolve(safe(dsId)+".meta.json"); }

    private static String safe(String s){
        StringBuilder sb=new StringBuilder(s.length());
        for(char c: s.toCharArray()){
            if (Character.isLetterOrDigit(c)||c=='_'||c=='-') sb.append(c); else sb.append('_');
        }
        return sb.toString();
    }
    private static boolean isBlank(String s){ return s==null || s.isBlank(); }

    private static String sha256Hex(byte[] data) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        return HexFormat.of().formatHex(md.digest(data));
    }
}
