package com.cmp.agent;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;

import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.file.*;
/** CMP 精简登记写入器（幂等+文件锁） */
public final class CmpRegWriter {
    private static final ObjectMapper M = new ObjectMapper();
    private final Path file;
    public CmpRegWriter(Path root, String dsId){ this.file = root.resolve(dsId).resolve("cmp-reg.json"); }
    public void addStart(String dsId, int version, String stateB64) throws IOException {
        withLock(() -> {
            ObjectNode root = readOrInit();
            ArrayNode starts = array(root, "starts");
            for (JsonNode n: starts) {
                if (n.path("version").asInt() == version) {
                    if (!n.hasNonNull("stateB64")) ((ObjectNode)n).put("stateB64", stateB64);
                    write(root); return;
                }
            }
            ObjectNode entry = M.createObjectNode();
            entry.put("version", version); entry.put("stateB64", stateB64);
            starts.add(entry); write(root);
        });
    }
    public void addBreak(String dsId, int version) throws IOException {
        withLock(() -> {
            ObjectNode root = readOrInit();
            ArrayNode breaks = array(root, "breaks");
            for (JsonNode n: breaks) if (n.path("version").asInt()==version) { write(root); return; }
            ObjectNode entry = M.createObjectNode();
            entry.put("version", version); entry.put("break", true);
            breaks.add(entry); write(root);
        });
    }
    private interface IO { void run() throws IOException; }
    private void withLock(IO body) throws IOException {
        Files.createDirectories(file.getParent());
        try (FileChannel ch = FileChannel.open(file, StandardOpenOption.CREATE, StandardOpenOption.WRITE, StandardOpenOption.READ)) {
            try (java.nio.channels.FileLock lock = ch.lock()) { body.run(); }
        }
    }
    private ObjectNode readOrInit() throws IOException {
        if (!Files.exists(file)) {
            ObjectNode n = M.createObjectNode();
            n.set("starts", M.createArrayNode()); n.set("breaks", M.createArrayNode()); return n;
        }
        return (ObjectNode) M.readTree(Files.readAllBytes(file));
    }
    private ArrayNode array(ObjectNode root, String k){
        JsonNode n = root.get(k);
        if (n!=null && n.isArray()) return (ArrayNode) n;
        ArrayNode a = M.createArrayNode(); root.set(k, a); return a;
    }
    private void write(ObjectNode n) throws IOException {
        Files.write(file, M.writerWithDefaultPrettyPrinter().writeValueAsBytes(n));
    }
}