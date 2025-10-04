package com.cmp.cloud.api;

import com.cmp.cloud.auth.CapVerifier;
import com.cmp.cloud.service.StateStore;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.*;
import org.slf4j.Logger; import org.slf4j.LoggerFactory; import org.slf4j.MDC;
import org.springframework.http.ResponseEntity;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.*;

import javax.validation.Valid;




@RestController
@RequestMapping("/api/v1/search")
@Validated
public class SearchController {

    private static final Logger log = LoggerFactory.getLogger(SearchController.class);
    private static final ObjectMapper M = new ObjectMapper();

    private final CapVerifier capVerifier;
    private final StateStore stateStore;

    public SearchController(CapVerifier capVerifier, StateStore stateStore){
        this.capVerifier = capVerifier;
        this.stateStore = stateStore;
    }

    @PostMapping("/byTagAuth")
    public ResponseEntity<JsonNode> byTagAuth(@Valid @RequestBody JsonNode req) {
        long t0 = System.currentTimeMillis();
        String reqId = MDC.get("reqId");

        String dsId = txt(req, "dsId");
        String clientId = txt(req, "clientId");
        int version = req.path("version").asInt(-1);
        String capB64 = txt(req, "capB64");

        ObjectNode out = JsonNodeFactory.instance.objectNode();
        ArrayNode grants = JsonNodeFactory.instance.arrayNode();
        String skB64 = null; boolean brk = false; String reason = "OK";

        try {
            if (dsId==null || clientId==null || version<0 || capB64==null) {
                reason = "bad params";
                return ok(out, dsId, clientId, version, skB64, brk, grants, reason);
            }

            var vr = capVerifier.verify(java.util.Base64.getDecoder().decode(capB64), dsId, clientId);
            if (!vr.ok) {
                reason = "verify fail: " + vr.reason;
                return ok(out, dsId, clientId, version, skB64, brk, grants, reason);
            }
            var cap = vr.cap;


            boolean allowed = true;
            if (cap.has("states") && cap.get("states").isArray()){
                allowed = false;
                for (JsonNode s : cap.get("states")){
                    int from = s.path("from").asInt(Integer.MIN_VALUE);
                    int to   = s.path("to").asInt(Integer.MAX_VALUE);
                    if (version >= from && version <= to) { allowed = true; break; }
                }
            }
            if (!allowed){
                reason = "version not allowed by cap.states";
                return ok(out, dsId, clientId, version, skB64, brk, grants, reason);
            }


            StateStore.Sk entry = stateStore.findSk(dsId, version);
            if (entry != null) {
                skB64 = entry.skB64;
                brk = entry.brk;
            }

            // 回传 grants（兼容）
            if (cap.has("states") && cap.get("states").isArray()){
                for (JsonNode s : cap.get("states")){
                    ObjectNode g = JsonNodeFactory.instance.objectNode();
                    g.put("from", s.path("from").asInt());
                    g.put("to",   s.path("to").asInt());
                    if (s.has("break")) g.put("break", s.path("break").asBoolean());
                    grants.add(g);
                }
            }
            if (cap.has("scopes") && cap.get("scopes").isArray()){
                out.set("scopes", cap.get("scopes"));
            }

            return ok(out, dsId, clientId, version, skB64, brk, grants, reason);

        } catch (Exception e) {
            reason = "exception: " + e.getMessage();
            return ok(out, dsId, clientId, version, skB64, brk, grants, reason);
        } finally {
            long ms = System.currentTimeMillis() - t0;
            log.info("reqId={} api=byTagAuth dsId={} clientId={} v={} sk?={} break={} ms={} reason={}",
                    safe(reqId), safe(dsId), safe(clientId), version, (skB64!=null), brk, ms, reason);
        }
    }

    private static ResponseEntity<JsonNode> ok(ObjectNode out, String dsId, String clientId,
                                               int version, String skB64, boolean brk,
                                               ArrayNode grants, String reason){
        out.put("dsId", safe(dsId));
        out.put("clientId", safe(clientId));
        out.put("version", version);
        if (skB64==null) out.putNull("skB64"); else out.put("skB64", skB64);
        out.put("break", brk);
        out.set("grants", grants);
        out.put("reason", reason);
        return ResponseEntity.ok(out);
    }

    private static String txt(JsonNode n, String f){ JsonNode v=n.get(f); return (v==null||v.isNull())? null : v.asText(null); }
    private static String safe(String s){ return s==null? "-" : s; }
}
