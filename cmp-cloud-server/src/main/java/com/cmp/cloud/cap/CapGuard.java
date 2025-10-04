package com.cmp.cloud.cap;

import com.cmp.cloud.auth.CapVerifier;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import javax.servlet.http.HttpServletRequest;
import java.nio.charset.StandardCharsets;
import java.util.*;









@Component
public final class CapGuard {

    private static final ObjectMapper M = new ObjectMapper();

    private final CapVerifier verifier;
    private final boolean devMode;
    private final String devIssuer;

    public CapGuard(CapVerifier verifier,
                    @Value("${cmp.cap.devMode:true}") boolean devMode,
                    @Value("${cmp.cap.devIssuer:dev}") String devIssuer) {
        this.verifier = verifier;
        this.devMode = devMode;
        this.devIssuer = devIssuer;
    }


    public static final class CapException extends RuntimeException {
        public final int status;
        public CapException(int status, String message) { super(message); this.status = status; }
    }


    public String devIssue(String clientId, String dsId, Number startsEpochSeconds, Number expSeconds, Number qps) {
        if (!devMode) throw new CapException(403, "dev issuance disabled");
        if (clientId == null || dsId == null || startsEpochSeconds == null || expSeconds == null || qps == null) {
            throw new CapException(400, "devIssue: null args");
        }
        long nbf = startsEpochSeconds.longValue();
        long exp = nbf + Math.max(expSeconds.longValue(), 60L); // 保底 60s
        int  iqps = qps.intValue();

        ObjectNode cap = M.createObjectNode();
        cap.put("iss", devIssuer);
        cap.put("capId", UUID.randomUUID().toString());
        cap.put("clientId", clientId);
        cap.put("dsId", dsId);
        cap.put("nbf", nbf);
        cap.put("exp", exp);
        cap.put("qps", iqps);


        ArrayNode states = cap.putArray("states");
        ObjectNode rg = M.createObjectNode();
        rg.put("from", Integer.MIN_VALUE);
        rg.put("to", Integer.MAX_VALUE);
        states.add(rg);

        String json = cap.toString();
        return java.util.Base64.getEncoder().encodeToString(json.getBytes(StandardCharsets.UTF_8));
    }


    public void guardGetSk(HttpServletRequest http, String dsId, Number version, Number frontier) throws CapException {

        if (version == null || frontier == null) {
            if (devMode) return;
            throw new CapException(400, "version/frontier null");
        }
        int v = version.intValue();

        String capB64   = firstNonBlank(http.getHeader("X-Cap-B64"), http.getParameter("capB64"));
        String clientId = firstNonBlank(http.getHeader("X-Client-Id"), http.getParameter("clientId"));

        if ((capB64 == null || capB64.isBlank()) || (clientId == null || clientId.isBlank())) {
            if (devMode) return;
            throw new CapException(401, "missing capB64/clientId");
        }

        final byte[] capBytes;
        try { capBytes = java.util.Base64.getDecoder().decode(capB64); }
        catch (Exception e) { throw new CapException(400, "capB64 malformed"); }

        var vr = verifier.verify(capBytes, dsId, clientId);
        if (!vr.ok) throw new CapException(403, "verify fail: " + vr.reason);

        if (!isVersionAllowed(v, rangesFromCap(vr.cap))) {
            throw new CapException(403, "version not allowed");
        }
    }

    /* ================== byTagAuth / byTrapdoor 解析（可选） ================== */
    public static TagAuth requireTagAuth(JsonNode body) {
        String dsId = text(body, "dsId");
        String clientId = text(body, "clientId");
        String capB64 = text(body, "capB64");
        int version = body.path("version").asInt(-1);

        if (isBlank(dsId))  throw new IllegalArgumentException("dsId missing");
        if (isBlank(clientId)) throw new IllegalArgumentException("clientId missing");
        if (isBlank(capB64)) throw new IllegalArgumentException("capB64 missing");
        if (!isBase64(capB64)) throw new IllegalArgumentException("capB64 not base64");
        if (version < 0) throw new IllegalArgumentException("version < 0");

        return new TagAuth(dsId, clientId, version, capB64);
    }

    public static TrapdoorRequest requireTrapdoor(JsonNode body) {
        String dsId = text(body, "dsId");
        String clientId = text(body, "clientId");
        String capB64 = text(body, "capB64");
        JsonNode arrNode = body.get("trapdoors");

        if (isBlank(dsId)) throw new IllegalArgumentException("dsId missing");
        if (isBlank(clientId)) throw new IllegalArgumentException("clientId missing");
        if (isBlank(capB64)) throw new IllegalArgumentException("capB64 missing");
        if (!isBase64(capB64)) throw new IllegalArgumentException("capB64 not base64");
        if (arrNode == null || !arrNode.isArray() || ((ArrayNode)arrNode).isEmpty())
            throw new IllegalArgumentException("trapdoors[] missing");

        ArrayList<Trapdoor> list = new ArrayList<>();
        for (JsonNode t : (ArrayNode) arrNode) {
            int ver = t.path("version").asInt(Integer.MIN_VALUE);
            String tdB64 = text(t, "tdB64");
            String ctB64 = text(t, "ctB64");
            if (ver == Integer.MIN_VALUE) throw new IllegalArgumentException("trapdoor.version missing");
            if (isBlank(tdB64)) throw new IllegalArgumentException("trapdoor.tdB64 missing");
            if (isBlank(ctB64)) throw new IllegalArgumentException("trapdoor.ctB64 missing");
            if (!isBase64(tdB64)) throw new IllegalArgumentException("tdB64 not base64");
            if (!isBase64(ctB64)) throw new IllegalArgumentException("ctB64 not base64");
            list.add(new Trapdoor(ver, tdB64, ctB64));
        }
        return new TrapdoorRequest(dsId, clientId, capB64, List.copyOf(list));
    }

    /* ================== CAP 区间工具 ================== */
    public static List<int[]> rangesFromCap(JsonNode cap) {
        Objects.requireNonNull(cap, "cap");
        ArrayList<int[]> ranges = new ArrayList<>();
        if (cap.has("states") && cap.get("states").isArray()) {
            for (JsonNode s : cap.get("states")) {
                int from = s.path("from").asInt(Integer.MIN_VALUE);
                int to   = s.path("to").asInt(Integer.MAX_VALUE);
                ranges.add(new int[]{from, to});
            }
        } else {
            ranges.add(new int[]{Integer.MIN_VALUE, Integer.MAX_VALUE});
        }
        return List.copyOf(ranges);
    }

    public static boolean isVersionAllowed(int version, List<int[]> ranges) {
        for (int[] r : ranges) if (version >= r[0] && version <= r[1]) return true;
        return false;
    }


    public static final class TagAuth {
        public final String dsId, clientId, capB64; public final int version;
        public TagAuth(String dsId, String clientId, int version, String capB64) {
            this.dsId = dsId; this.clientId = clientId; this.version = version; this.capB64 = capB64;
        }
    }
    public static final class Trapdoor {
        public final int version; public final String tdB64, ctB64;
        public Trapdoor(int version, String tdB64, String ctB64){ this.version=version; this.tdB64=tdB64; this.ctB64=ctB64; }
    }
    public static final class TrapdoorRequest {
        public final String dsId, clientId, capB64; public final List<Trapdoor> trapdoors;
        public TrapdoorRequest(String dsId, String clientId, String capB64, List<Trapdoor> trapdoors) {
            this.dsId = dsId; this.clientId = clientId; this.capB64 = capB64; this.trapdoors = trapdoors;
        }
    }

    /* ================== 杂项 ================== */
    private static String text(JsonNode n, String f){ JsonNode v=(n==null?null:n.get(f)); return (v==null||v.isNull())? null : v.asText(); }
    private static boolean isBlank(String s){ return s==null || s.isBlank(); }
    private static boolean isBase64(String s){ try{ java.util.Base64.getDecoder().decode(s); return true;}catch(Exception e){ return false; } }
    private static String firstNonBlank(String a, String b){ return !isBlank(a)? a : (!isBlank(b)? b : null); }
}
