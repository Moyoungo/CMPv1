package com.cmp.service;

import static spark.Spark.*;

import com.cmp.protocol.dto.CmpGrantRequest;
import com.cmp.protocol.dto.ScprfAggBundle;
import com.cmp.protocol.dto.ScprfGrantResponse;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;

import java.io.BufferedWriter;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.time.Instant;
import java.util.*;
import java.util.stream.Collectors;

/**
 * CMP 授权（SC-PRF）——修正版
 * 1) 同一 dsId 的多个 startVersion 全保留，不再被“最后一个”覆盖
 * 2) 写授权审计 grants.ndjson
 * 3) 严格只认登记起点（cmp-reg.json），不回退云侧
 */
public class CmpScprfServiceApp {

    // ---------- 配置 ----------
    private static final ObjectMapper M = new ObjectMapper();

    private static final int    PORT            = Integer.getInteger("cmp.port", 6060);
    private static final String CMP_KEY_PATH    = System.getProperty("cmp.sk.path",    "cmp-secrets/cmp-ed25519.json");
    private static final String CMP_REG_ROOT    = System.getProperty("cmp.reg.root",   "agent-work/cmp");
    private static final String SC_ROOT_STORE   = System.getProperty("scprf.root.path","cmp-secrets/scprf-root-keys.json");
    private static final int    TREE_DEPTH      = Integer.getInteger("scprf.depth", 16);
    private static final String NAMESPACE       = System.getProperty("scprf.ns",       "cmp.default");
    private static final long   GRANT_TTL_MS    = Long.getLong("scprf.grant.ttl.ms",   7L*24*3600*1000);
    private static final String AUDIT_DIR       = System.getProperty("cmp.audit.dir",  "agent-work/audit");

    public static void main(String[] args) throws Exception {
        port(PORT);
        get("/health/scprf", (req, res) -> "ok");

        final KeyPair cmpKey = Ed25519Util.loadOrCreateKey(CMP_KEY_PATH);
        final PrivateKey sk = cmpKey.getPrivate();
        final PublicKey  pk = cmpKey.getPublic();

        final String epochId = java.time.LocalDate.now().toString().replace("-", "");
        final byte[] epochRoot = ScprfRoots.loadOrCreateEpochRoot(SC_ROOT_STORE, epochId);

        post("/api/v1/cmp/grant/scprf", (req, res) -> handleGrant(scCtx(sk, pk, epochId, epochRoot), req, res));
    }

    private record ScCtx(PrivateKey sk, PublicKey pk, String epochId, byte[] epochRoot) {}
    private static ScCtx scCtx(PrivateKey sk, PublicKey pk, String epochId, byte[] epochRoot) {
        return new ScCtx(sk, pk, epochId, epochRoot);
    }

    // ---------- 处理授权 ----------
    private static Object handleGrant(ScCtx ctx, spark.Request req, spark.Response res) throws Exception {
        res.type("application/json; charset=utf-8");

        // 打印收到的原始请求，便于你调试观察
        System.out.println("REQ BODY = " + req.body());

        final CmpGrantRequest in;
        try {
            in = M.readValue(req.body(), CmpGrantRequest.class);
        } catch (Exception e) {
            res.status(400);
            return jsonError("bad_request", e.getMessage());
        }
        if (in == null || in.requests == null || in.requests.isEmpty()) {
            res.status(400);
            return jsonError("bad_request", "requests 不能为空");
        }

        // 1) 收集“逐条请求”并保留顺序（不再覆盖）
        final List<ReqItem> wanted = new ArrayList<>();
        for (CmpGrantRequest.Item it : in.requests) {
            if (it == null || it.dsId == null) continue;
            wanted.add(new ReqItem(it.dsId, it.startVersion));
        }

        // 2) 严格只认登记起点；逐条命中
        final List<ScprfGrantResponse.Item> grantItems = new ArrayList<>();
        final Set<String> dsGranted = new LinkedHashSet<>(); // 命中过至少一个起点的 ds
        for (ReqItem w : wanted) {
            String st = loadStartStateStrict(w.dsId(), w.version());
            ScprfGrantResponse.Item gi = new ScprfGrantResponse.Item();
            gi.dsId = w.dsId();
            gi.startVersion = w.version();
            gi.startStateB64 = st; // 命中才非空
            grantItems.add(gi);
            if (st != null) dsGranted.add(w.dsId());
        }

        // 3) 计算覆盖节点（只按“命中起点的 ds 集合”）
        final String grantId = UUID.randomUUID().toString();
        final byte[] sessionRoot = hmacSha256(ctx.epochRoot(), ("GRANT|" + grantId).getBytes(StandardCharsets.UTF_8));

        final ScprfCover cover = new ScprfCover(TREE_DEPTH);
        for (String dsId : dsGranted) {
            cover.addLeaf(ScprfUtil.leafIndexOf(dsId, TREE_DEPTH, NAMESPACE));
        }
        final List<ScprfAggBundle.Node> nodes = cover.minimalCover().stream()
                .map(p -> new ScprfAggBundle.Node(p, b64(ScprfUtil.deriveNodeKey(sessionRoot, p))))
                .collect(Collectors.toList());

        // 4) 组装响应
        long now = Instant.now().toEpochMilli();
        long exp = now + GRANT_TTL_MS;

        ScprfGrantResponse out = new ScprfGrantResponse();
        out.grantId = grantId;
        out.issuedAtEpochMs = now;
        out.expiresAtEpochMs = exp;

        ScprfAggBundle bundle = new ScprfAggBundle();
        bundle.epochId = ctx.epochId();
        bundle.treeDepth = TREE_DEPTH;
        bundle.namespace = NAMESPACE;
        bundle.nodes = nodes;
        out.bundle = bundle;

        out.grants = grantItems; // 与请求一一对应（保持顺序）

        // 5) 审计（无论是否命中都记一行）
        writeGrantAudit(out, wanted, dsGranted, nodes);

        // 6) Ed25519 签名
        ObjectNode resp = (ObjectNode) M.valueToTree(out);
        byte[] canonical = Ed25519Util.canonicalJsonBytes(M, resp);
        String sigB64 = Ed25519Util.signB64(ctx.sk(), canonical);
        resp.put("signatureB64", sigB64);
        resp.put("cmpPublicKeyB64", b64(ctx.pk().getEncoded()));

        return M.writerWithDefaultPrettyPrinter().writeValueAsString(resp);
    }

    // ---------- 数据结构 ----------
    private record ReqItem(String dsId, int version) {}

    // ---------- 严格只认登记起点 ----------
    private static String loadStartStateStrict(String dsId, int version) throws IOException {
        Path p = Paths.get(CMP_REG_ROOT, dsId, "cmp-reg.json");
        if (!Files.exists(p)) return null;
        JsonNode root = M.readTree(Files.readAllBytes(p));
        JsonNode arr = root.get("starts");
        if (arr != null && arr.isArray()) {
            for (JsonNode n : arr) {
                if (n.path("version").asInt(Integer.MIN_VALUE) == version) {
                    for (String k : new String[]{"stateB64","stB64","state","st","valueB64"}) {
                        JsonNode v = n.get(k);
                        if (v != null && v.isTextual()) return v.asText();
                    }
                }
            }
        }
        return null;
    }

    // ---------- 审计 ----------
    private static void writeGrantAudit(ScprfGrantResponse out,
                                        List<ReqItem> wanted,
                                        Set<String> dsGranted,
                                        List<ScprfAggBundle.Node> nodes) {
        try {
            Path dir = Paths.get(AUDIT_DIR);
            Files.createDirectories(dir);
            Path f = dir.resolve("grants.ndjson");
            try (BufferedWriter w = Files.newBufferedWriter(f, StandardCharsets.UTF_8,
                    StandardOpenOption.CREATE, StandardOpenOption.APPEND)) {
                Map<String,Object> line = new LinkedHashMap<>();
                line.put("ts", Instant.now().toString());
                line.put("grantId", out.grantId);
                line.put("epochId", out.bundle.epochId);
                line.put("expiresAt", out.expiresAtEpochMs);
                // 请求明细（保持顺序）
                List<Map<String,Object>> reqs = new ArrayList<>();
                for (ScprfGrantResponse.Item gi : out.grants) {
                    Map<String,Object> r = new LinkedHashMap<>();
                    r.put("dsId", gi.dsId);
                    r.put("startVersion", gi.startVersion);
                    r.put("hit", gi.startStateB64 != null);
                    reqs.add(r);
                }
                line.put("requests", reqs);
                // 命中的 ds 集合 & 覆盖节点
                line.put("grantedDs", dsGranted.toArray(new String[0]));
                line.put("coverNodes", nodes.stream().map(n->n.path).toArray(String[]::new));
                w.write(M.writeValueAsString(line));
                w.write('\n');
            }
        } catch (Exception ignore) {
            // 审计失败不影响主流程
        }
    }

    // ---------- SC-PRF 工具 ----------
    static final class ScprfRoots {
        static byte[] loadOrCreateEpochRoot(String storePath, String epochId) throws IOException {
            Path p = Paths.get(storePath);
            final ObjectNode root;
            if (Files.exists(p)) {
                root = (ObjectNode) M.readTree(Files.readAllBytes(p));
            } else {
                Files.createDirectories(p.getParent());
                root = M.createObjectNode();
                root.set("epochs", M.createObjectNode());
            }
            ObjectNode epochs = (ObjectNode) root.with("epochs");
            JsonNode n = epochs.get(epochId);
            byte[] key;
            if (n != null && n.isTextual()) {
                key = Base64.getDecoder().decode(n.asText());
            } else {
                key = new byte[32];
                new java.security.SecureRandom().nextBytes(key);
                epochs.put(epochId, b64(key));
                Files.write(p, M.writerWithDefaultPrettyPrinter().writeValueAsBytes(root));
            }
            return key;
        }
    }

    static final class ScprfCover {
        private final int depth;
        private final Set<String> nodes = new HashSet<>();
        ScprfCover(int depth) { this.depth = depth; }
        void addLeaf(int leafIndex) {
            if (leafIndex < 0 || leafIndex >= (1<<depth))
                throw new IllegalArgumentException("leaf out of range");
            nodes.add(String.format("%" + depth + "s",
                    Integer.toBinaryString(leafIndex)).replace(' ', '0'));
        }
        List<String> minimalCover() {
            Set<String> work = new HashSet<>(nodes);
            boolean changed;
            do {
                changed = false;
                Map<Integer,List<String>> byLen =
                        work.stream().collect(Collectors.groupingBy(String::length));
                for (int L = depth; L >= 1; L--) {
                    List<String> level = byLen.getOrDefault(L, Collections.emptyList());
                    if (level.isEmpty()) continue;
                    Set<String> levelSet = new HashSet<>(level);
                    Set<String> rm = new HashSet<>(), add = new HashSet<>();
                    for (String p : level) {
                        if (rm.contains(p)) continue;
                        String sib = p.substring(0, L-1) + (p.charAt(L-1)=='0'?'1':'0');
                        if (levelSet.contains(sib)) {
                            rm.add(p); rm.add(sib);
                            add.add(p.substring(0, L-1));
                        }
                    }
                    if (!rm.isEmpty()) {
                        work.removeAll(rm);
                        work.addAll(add);
                        changed = true;
                        break;
                    }
                }
            } while (changed);
            return work.stream().filter(s->!s.isEmpty())
                    .sorted(Comparator.comparingInt(String::length))
                    .collect(Collectors.toList());
        }
    }

    static final class ScprfUtil {
        static int leafIndexOf(String dsId, int depth, String namespace) {
            byte[] h = sha256((namespace + "|" + dsId).getBytes(StandardCharsets.UTF_8));
            int v = ((h[0] & 0xff) << 8) | (h[1] & 0xff);
            int mask = (1 << depth) - 1;
            return v & mask;
        }
        static byte[] deriveNodeKey(byte[] sessionRoot, String path) {
            byte[] k = Arrays.copyOf(sessionRoot, sessionRoot.length);
            for (int i=0;i<path.length();i++) {
                k = hmacSha256(k, new byte[]{ (byte)(path.charAt(i)=='0'?'L':'R') });
            }
            return k;
        }
    }

    // ---------- 通用 ----------
    private static String jsonError(String code, String msg) throws IOException {
        ObjectNode n = M.createObjectNode();
        n.put("code", code); n.put("message", msg);
        return M.writeValueAsString(n);
    }
    private static String b64(byte[] v) { return Base64.getEncoder().encodeToString(v); }
    private static byte[] hmacSha256(byte[] key, byte[] input) {
        try {
            javax.crypto.Mac mac = javax.crypto.Mac.getInstance("HmacSHA256");
            mac.init(new javax.crypto.spec.SecretKeySpec(key, "HmacSHA256"));
            return mac.doFinal(input);
        } catch (Exception e) { throw new RuntimeException(e); }
    }
    private static byte[] sha256(byte[] input) {
        try {
            java.security.MessageDigest md = java.security.MessageDigest.getInstance("SHA-256");
            return md.digest(input);
        } catch (Exception e) { throw new RuntimeException(e); }
    }
}
