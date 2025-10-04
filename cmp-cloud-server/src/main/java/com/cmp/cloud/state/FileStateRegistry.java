package com.cmp.cloud.state;

import com.cmp.cloud.model.BreakKey;
import com.cmp.cloud.model.PresentKey;
import com.cmp.cloud.model.StateKey;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.io.BufferedReader;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;
import java.util.HashMap;
import java.util.Iterator;
import java.util.Map;

public class FileStateRegistry {
    private final Path file;
    private final ObjectMapper M = new ObjectMapper();
    private final Map<String, Map<Integer, StateKey>> cache = new HashMap<>();

    public FileStateRegistry(Path file) {
        this.file = file;
        reload();
    }

    public synchronized void reload() {
        cache.clear();
        if (!Files.exists(file)) return;

        try (BufferedReader br = Files.newBufferedReader(file, StandardCharsets.UTF_8)) {
            StringBuilder sb = new StringBuilder();
            String line;
            while ((line = br.readLine()) != null) {
                sb.append(line).append('\n');
            }
            String s = sb.toString();
            if (s.trim().isEmpty()) return; // 兼容 isBlank()

            JsonNode root = M.readTree(s);
            Iterator<String> itDs = root.fieldNames();
            while (itDs.hasNext()) {
                String ds = itDs.next();
                Map<Integer, StateKey> inner = new HashMap<>();
                JsonNode o = root.get(ds);

                Iterator<String> itVer = o.fieldNames();
                while (itVer.hasNext()) {
                    String verStr = itVer.next();
                    JsonNode v = o.get(verStr);
                    String type = v.path("type").asText("break");
                    if ("present".equals(type)) {
                        String b64 = v.path("skB64").asText(null);
                        if (b64 != null) {
                            byte[] sk = Base64.getDecoder().decode(b64);
                            inner.put(Integer.parseInt(verStr), new PresentKey(sk));
                        } else {
                            inner.put(Integer.parseInt(verStr), new BreakKey());
                        }
                    } else {
                        inner.put(Integer.parseInt(verStr), new BreakKey());
                    }
                }
                cache.put(ds, inner);
            }
        } catch (IOException ignore) {
            // 可以按需记录日志
        }
    }

    public synchronized StateKey getSk(String dsId, int version) {
        Map<Integer, StateKey> m = cache.get(dsId);
        if (m == null) return new BreakKey();
        StateKey r = m.get(version);
        return r != null ? r : new BreakKey();
    }
}
