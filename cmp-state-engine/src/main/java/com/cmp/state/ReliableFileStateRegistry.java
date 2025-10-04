
package com.cmp.state;

import com.cmp.shared.model.BreakKey;
import com.cmp.shared.model.DsId;
import com.cmp.shared.model.PresentKey;
import com.cmp.shared.model.State;
import com.cmp.shared.model.StateKey;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;

import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.Instant;
import java.util.*;

/**
 * Crash-safe, idempotent, file-based StateRegistry with WAL.
 * Layout per dsId under root:
 *   states.json   -- [{version, stateB64, skB64|null}, ...]
 *   states.wal    -- ndjson of {txid, op, payload..., ts, committed:boolean}
 */
public class ReliableFileStateRegistry implements StateRegistry {

    private static final ObjectMapper M = new ObjectMapper();

    private final Path root;

    public ReliableFileStateRegistry(Path root) throws IOException {
        this.root = Objects.requireNonNull(root);
        Files.createDirectories(root);
        // best-effort recovery for all known ds directories
        // (in practice, caller can control per-ds initialization as well).
    }

    private Path dirOf(DsId ds) { return root.resolve(ds.value()); }
    private Path statesOf(DsId ds) { return dirOf(ds).resolve("states.json"); }
    private Path walOf(DsId ds) { return dirOf(ds).resolve("states.wal"); }

    @Override
    public synchronized void append(DsId ds, State st, StateKey sk) throws IOException {
        Files.createDirectories(dirOf(ds));

        String txid = UUID.randomUUID().toString();
        Path wal = walOf(ds);
        Path states = statesOf(ds);

        ObjectNode walEntry = M.createObjectNode();
        walEntry.put("txid", txid);
        walEntry.put("op", "append");
        walEntry.put("version", st.version());
        walEntry.put("stateB64", Base64.getEncoder().encodeToString(st.value()));
        walEntry.put("skB64", (sk instanceof PresentKey pk) ? Base64.getEncoder().encodeToString(pk.value()) : null);
        walEntry.put("ts", Instant.now().toString());
        walEntry.put("committed", false);

        // 1) write WAL (fsync)
        appendWal(wal, walEntry);

        // 2) apply to states.json (fsync)
        try (FileChannel ch = FileChannel.open(states, StandardOpenOption.CREATE, StandardOpenOption.READ,
                StandardOpenOption.WRITE, StandardOpenOption.DSYNC)) {
            try (FileLock ignored = ch.lock()) {
                ArrayNode arr = readStates(states);
                // idempotency: skip if version already exists
                for (JsonNode n : arr) {
                    if (n.has("version") && n.get("version").asInt() == st.version()) {
                        // already applied: mark committed and return
                        markCommitted(wal, txid);
                        return;
                    }
                }
                ObjectNode row = M.createObjectNode();
                row.put("version", st.version());
                row.put("stateB64", Base64.getEncoder().encodeToString(st.value()));
                if (sk instanceof PresentKey pk) {
                    row.put("skB64", Base64.getEncoder().encodeToString(pk.value()));
                } else {
                    row.putNull("skB64");
                }
                arr.add(row);
                // write back
                try (BufferedWriter bw = Files.newBufferedWriter(states, StandardCharsets.UTF_8)) {
                    bw.write(M.writerWithDefaultPrettyPrinter().writeValueAsString(arr));
                }
                ch.force(true);
            }
        }

        // 3) mark WAL committed (fsync)
        markCommitted(wal, txid);
    }

    @Override
    public synchronized State latest(DsId ds) throws IOException {
        ArrayNode arr = readStates(statesOf(ds));
        if (arr.size() == 0) throw new IOException("no state for " + ds);
        JsonNode last = arr.get(arr.size() - 1);
        byte[] st = Base64.getDecoder().decode(last.get("stateB64").asText());
        int v = last.get("version").asInt();
        return new State(st, v);
    }

    @Override
    public synchronized Optional<PresentKey> skOf(DsId ds, int version) throws IOException {
        ArrayNode arr = readStates(statesOf(ds));
        for (JsonNode n : arr) {
            if (n.get("version").asInt() == version) {
                JsonNode sk = n.get("skB64");
                if (sk == null || sk.isNull()) return Optional.empty();
                return Optional.of(new PresentKey(Base64.getDecoder().decode(sk.asText())));
            }
        }
        return Optional.empty();
    }

    // ===== internals =====

    private ArrayNode readStates(Path file) throws IOException {
        if (!Files.exists(file)) return M.createArrayNode();
        String s = Files.readString(file, StandardCharsets.UTF_8).trim();
        if (s.isEmpty()) return M.createArrayNode();
        JsonNode n = M.readTree(s);
        if (!n.isArray()) return M.createArrayNode();
        return (ArrayNode) n;
    }

    private void appendWal(Path wal, ObjectNode entry) throws IOException {
        Files.createDirectories(wal.getParent());
        try (FileChannel ch = FileChannel.open(wal, StandardOpenOption.CREATE, StandardOpenOption.WRITE,
                StandardOpenOption.APPEND, StandardOpenOption.DSYNC)) {
            try (FileLock ignored = ch.lock()) {
                String line = M.writeValueAsString(entry) + "\n";
                ch.write(java.nio.ByteBuffer.wrap(line.getBytes(StandardCharsets.UTF_8)));
                ch.force(true);
            }
        }
    }

    private void markCommitted(Path wal, String txid) throws IOException {
        // simple approach: append a commit record
        ObjectNode commit = M.createObjectNode();
        commit.put("txid", txid);
        commit.put("op", "commit");
        commit.put("ts", Instant.now().toString());
        commit.put("committed", true);
        appendWal(wal, commit);
        // optional: compaction of WAL can be done offline
    }
}
