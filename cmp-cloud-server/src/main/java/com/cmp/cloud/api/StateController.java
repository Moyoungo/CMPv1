package com.cmp.cloud.api;

import com.cmp.cloud.service.StateStore;
import com.cmp.cloud.service.StateStore.Conflict;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.util.Base64;










@RestController
@RequestMapping("/api/v1/state")
public class StateController {

    private static final ObjectMapper M = new ObjectMapper();
    private final StateStore store;
    private final boolean authEnabled;
    private final String  authSecret;

    public StateController(StateStore store,
                           @Value("${cmp.state.auth.enabled:false}") boolean enabled,
                           @Value("${cmp.state.auth.secret:}") String secret){
        this.store = store;
        this.authEnabled = enabled;
        this.authSecret = (secret==null? "" : secret);
    }

    @PostMapping("/publish")
    public ResponseEntity<JsonNode> publish(@RequestBody String raw) {
        ObjectNode out = M.createObjectNode();
        try {

            if (authEnabled) {
                String sig = CurrentRequest.header("X-DS-SIG");
                if (sig == null || !safeEq(sig, hmacB64(authSecret, raw))) {
                    out.put("ok", false).put("reason", "auth failed");
                    return ResponseEntity.status(401).body(out);
                }
            }

            JsonNode body = M.readTree(raw);
            String dsId = body.path("dsId").asText(null);
            int version = body.path("version").asInt(-1);
            String skB64 = body.hasNonNull("skB64") ? body.get("skB64").asText() : null;
            String nextB64 = body.hasNonNull("nextStartB64") ? body.get("nextStartB64").asText() : null;
            boolean brk = body.path("break").asBoolean(false);

            if (dsId==null || version<0){
                return bad(out, "bad params");
            }
            // base64 校验
            if (skB64!=null && !isBase64(skB64)) return bad(out, "skB64 not base64");
            if (nextB64!=null && !isBase64(nextB64)) return bad(out, "nextStartB64 not base64");

            if (brk && skB64!=null) return bad(out, "break with skB64 not allowed");

            StateStore.Result r = store.publishMonotonic(dsId, version, skB64, nextB64, brk);
            out.put("ok", true);
            if (r.idempotent) out.put("idempotent", true);
            out.put("version", version);
            return ResponseEntity.ok(out);

        } catch (Conflict cf) {
            out.put("ok", false).put("reason", cf.getMessage());
            return ResponseEntity.status(409).body(out);
        } catch (Exception e) {
            out.put("ok", false).put("reason", e.getMessage());
            return ResponseEntity.status(500).body(out);
        }
    }

    /* ---------- helpers ---------- */

    private static ResponseEntity<JsonNode> bad(ObjectNode out, String reason){
        out.put("ok", false).put("reason", reason);
        return ResponseEntity.badRequest().body(out);
    }
    private static boolean isBase64(String s){
        try { Base64.getDecoder().decode(s); return true; } catch (Exception e) { return false; }
    }
    private static boolean safeEq(String a, String b){
        if (a==null || b==null || a.length()!=b.length()) return false;
        int r=0; for(int i=0;i<a.length();i++) r |= (a.charAt(i)^b.charAt(i)); return r==0;
    }
    private static String hmacB64(String secret, String msg) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
        return Base64.getEncoder().encodeToString(mac.doFinal(msg.getBytes(StandardCharsets.UTF_8)));
    }


    private static final class CurrentRequest {
        static String header(String k){
            try { return org.springframework.web.context.request.RequestContextHolder
                    .currentRequestAttributes() instanceof org.springframework.web.context.request.ServletRequestAttributes sra
                    ? sra.getRequest().getHeader(k) : null; }
            catch (Exception e){ return null; }
        }
    }
}
