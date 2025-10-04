package com.cmp.cloud.api;

import com.cmp.cloud.auth.CapVerifier;
import com.cmp.cloud.cap.CapGuard;
import com.cmp.index.FileIndexStore;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.*;
import java.util.Base64;
import java.util.stream.Collectors;














@RestController
@RequestMapping("/api/v1/search")
public class SearchByTrapdoorController {

    private static final ObjectMapper M = new ObjectMapper();

    private final FileIndexStore indexStore;
    private final CapVerifier capVerifier;

    public SearchByTrapdoorController(FileIndexStore indexStore, CapVerifier capVerifier) {
        this.indexStore = indexStore;
        this.capVerifier = capVerifier;
    }

    @PostMapping("/byTrapdoor")
    public ResponseEntity<JsonNode> byTrapdoor(@RequestBody JsonNode body) {
        ObjectNode out = M.createObjectNode();
        try {
            // ---------- 基本参数 ----------
            String dsId    = text(body, "dsId");
            String client  = text(body, "clientId");
            String capB64  = text(body, "capB64");
            ArrayNode arr  = (body != null && body.has("trapdoors") && body.get("trapdoors").isArray())
                    ? (ArrayNode) body.get("trapdoors") : null;

            if (isBlank(dsId) || isBlank(client) || isBlank(capB64) || arr == null || arr.isEmpty()) {
                return bad(out, "bad params");
            }

            // ---------- 验签 ----------
            final byte[] capBytes;
            try { capBytes = Base64.getDecoder().decode(capB64); }
            catch (Exception e) { return bad(out, "capB64 not base64"); }

            var vr = capVerifier.verify(capBytes, dsId, client);
            if (!vr.ok) {
                out.put("ok", false).put("reason", "verify fail: " + vr.reason);
                return ResponseEntity.status(403).body(out);
            }

            // ---------- 强制：必须有 states ----------
            if (!(vr.cap.has("states") && vr.cap.get("states").isArray() && vr.cap.get("states").size() > 0)) {
                out.put("ok", false).put("reason", "cap.states required");
                return ResponseEntity.status(403).body(out);
            }


            String capDs = vr.cap.path("dsId").asText(null);
            if (capDs != null && !capDs.equals(dsId)) {
                out.put("ok", false).put("reason", "cap.dsId mismatch");
                return ResponseEntity.status(403).body(out);
            }

            // ---------- 提取授权区间 ----------
            List<int[]> ranges = CapGuard.rangesFromCap(vr.cap);

            // ---------- 先整体校验所有版本都在授权内 ----------
            for (JsonNode t : arr) {
                int ver = t.path("version").asInt(Integer.MIN_VALUE);
                if (ver == Integer.MIN_VALUE) return bad(out, "trapdoor.version missing");
                if (!CapGuard.isVersionAllowed(ver, ranges)) {
                    out.put("ok", false).put("reason", "version " + ver + " not allowed");
                    return ResponseEntity.status(403).body(out);
                }
            }


            Set<String> docIds = new LinkedHashSet<>();
            for (JsonNode t : arr) {
                int ver = t.get("version").asInt();
                String tdB64 = text(t, "tdB64");
                String ctB64 = text(t, "ctB64");
                if (isBlank(tdB64) || isBlank(ctB64)) return bad(out, "tdB64/ctB64 missing");

                // base64 校验（两者都做）
                try { Base64.getDecoder().decode(tdB64); } catch (Exception e) { return bad(out, "tdB64 not base64"); }
                final byte[] ctKey;
                try { ctKey = Base64.getDecoder().decode(ctB64); } catch (Exception e) { return bad(out, "ctB64 not base64"); }

                List<String> ids = indexStore.searchDocIdsWithCt(dsId, tdB64, ver, ctKey);
                if (ids != null) docIds.addAll(ids);
            }

            out.put("ok", true);
            out.set("docs", M.valueToTree(docIds.stream().collect(Collectors.toList())));
            return ResponseEntity.ok(out);

        } catch (Exception e) {
            out.put("ok", false).put("reason", e.getMessage());
            return ResponseEntity.status(500).body(out);
        }
    }

    /* -------------- helpers -------------- */
    private static ResponseEntity<JsonNode> bad(ObjectNode out, String reason){
        out.put("ok", false).put("reason", reason);
        return ResponseEntity.badRequest().body(out);
    }
    private static String text(JsonNode n, String f) {
        if (n == null) return null;
        JsonNode v = n.get(f);
        return (v == null || v.isNull()) ? null : v.asText();
    }
    private static boolean isBlank(String s){ return s==null || s.isBlank(); }
}
