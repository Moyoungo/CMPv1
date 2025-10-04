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
 * CMP 授权服务（SC-PRF 聚合 + 严格起点 + 无 iMin/iMax）
 *
 * 功能要点：
 * 1) 只认登记起点：从 {cmp.reg.root}/{dsId}/cmp-reg.json 的 "starts" 读取；禁用回退 cloud states.json。
 * 2) SC-PRF 聚合：不再逐 DS 下发掩码；返回覆盖节点（绝不下发根密钥）。
 * 3) 不发 iMin/iMax/CAP；授权上界由“断点”在云端自然约束（你的主线）。
 * 4) 审计：每次发放写一行 grants.ndjson，便于对账与追责。
 * 5) 路由：/api/v1/cmp/grant 与 /api/v1/cmp/grant/scprf 行为一致（返回 ScprfGrantResponse JSON）。
 *
 * 可配置系统属性（-D）：
 *   cmp.port                默认 6060
 *   cmp.sk.path             默认 cmp-secrets/cmp-ed25519.json
 *   cmp.reg.root            默认 agent-work/cmp
 *   scprf.root.path         默认 cmp-secrets/scprf-root-keys.json
 *   scprf.depth             默认 16（支持 2^16 个数据源）
 *   scprf.ns                默认 cmp.default
 *   scprf.grant.ttl.ms      默认 7 天
 *   cmp.audit.dir           默认 agent-work/audit
 */
public class CmpServiceApp {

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
        get("/health", (req, res) -> "ok");
        get("/health/scprf", (req, res) -> "ok");

        final KeyPair cmpKey = Ed25519Util.loadOrCreateKey(CMP_KEY_PATH);
        final PrivateKey sk = cmpKey.getPrivate();
        final PublicKey  pk = cmpKey.getPublic();

        // 简单 epoch：yyyyMMdd；你可按需换成小时/周/版本号
        final String epochId = java.time.LocalDate.now().toString().replace("-", "");
        final byte[] epochRoot = ScprfRoots.loadOrCreateEpochRoot(SC_ROOT_STORE, epochId);

        // 主授权路由（SC-PRF）
        post("/api/v1/cmp/grant", (req, res) -> handleGrant(scCtx(sk, pk, epochId, epochRoot), req, res));
        // 兼容路由
        post("/api/v1/cmp/grant/scprf", (req, res) -> handleGrant(scCtx(sk, pk, epochId, epochRoot), req, res));
    }

    // ---------- 上下文 ----------
    private record ScCtx(PrivateKey sk, PublicKey pk, String epochId, byte[] epochRoot) {}
    private static ScCtx scCtx(PrivateKey sk, PublicKey pk, String epochId, byte[] epochRoot) {
        return new ScCtx(sk, pk, epochId, epochRoot);
    }

    // ---------- 处理授权 ----------
    private static Object handleGrant(ScCtx ctx, spark.Request req, spark.Response res) throws Exception {
        res.type("application/json; charset=utf-8");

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

        // 1) 解析请求，收集 dsId -> startVersion
        final Map<String,Integer> want = new LinkedHashMap<>();
        for (CmpGrantRequest.Item it : in.requests) {
            if (it == null || it.dsId == null) continue;
            want.put(it.dsId, it.startVersion);
        }

        // 2) 严格只认登记起点（cmp-reg.json），禁用回退
        final Map<String,String> dsStartStateB64 = new LinkedHashMap<>();
        for (Map.Entry<String,Integer> e : want.entrySet()) {
            final String dsId = e.getKey();
            final int v = e.getValue();
            final String st = loadStartStateStrict(dsId, v);
            dsStartStateB64.put(dsId, st); // 命中登记起点则非空；否则 null
        }

        // 3) 计算覆盖集合（仅包含命中登记起点的 ds）
        final List<String> grantedDs = dsStartStateB64.entrySet().stream()
                .filter(en -> en.getValue() != null)
                .map(Map.Entry::getKey)
                .collect(Collectors.toList());

        // 4) 每个授权使用会话根（root->sessionRoot），禁止跨授权拼接
        final String grantId = UUID.randomUUID().toString();
        final byte[] sessionRoot = hmacSha256(ctx.epochRoot(), ("GRANT|" + grantId).getBytes(StandardCharsets.UTF_8));

        // 5) 生成最小覆盖节点，并派生节点密钥（绝不下发 root）
        final ScprfCover cover = new ScprfCover(TREE_DEPTH);
        for (String dsId : grantedDs) {
            int leaf = ScprfUtil.leafIndexOf(dsId, TREE_DEPTH, NAMESPACE);
            cover.addLeaf(leaf);
        }
        final List<ScprfAggBundle.Node> nodes = cover.minimalCover().stream()
                .map(p -> new ScprfAggBundle.Node(p, b64(ScprfUtil.deriveNodeKey(sessionRoot, p))))
                .collect(Collectors.toList());

        // 6) 组装响应（无 iMin/iMax；无逐 DS 掩码）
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

        out.grants = new ArrayList<>();
        for (Map.Entry<String,Integer> e : want.entrySet()) {
            ScprfGrantResponse.Item gi = new ScprfGrantResponse.Item();
            gi.dsId = e.getKey();
            gi.startVersion = e.getValue();
            gi.startStateB64 = dsStartStateB64.get(e.getKey()); // 命中登记起点才非空
            out.grants.add(gi);
        }

        // 7) 审计（最小必要）：记录授权集合与覆盖节点
        writeGrantAudit(out, nodes);

        // 8) Ed25519 签名 + 公钥回传
        ObjectNode resp = (ObjectNode) M.valueToTree(out);
        byte[] canonical = Ed25519Util.canonicalJsonBytes(M, resp);
        String sigB64 = Ed25519Util.signB64(ctx.sk(), canonical);
        resp.put("signatureB64", sigB64);
        resp.put("cmpPublicKeyB64", b64(ctx.pk().getEncoded()));

        return M.writerWithDefaultPrettyPrinter().writeValueAsString(resp);
    }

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
    private static void writeGrantAudit(ScprfGrantResponse out, List<ScprfAggBundle.Node> nodes) {
        try {
            Path dir = Paths.get(AUDIT_DIR);
            Files.createDirectories(dir);
            Path f = dir.resolve("grants.ndjson");
            try (BufferedWriter w = Files.newBufferedWriter(f, StandardCharsets.UTF_8,
                    StandardOpenOption.CREATE, StandardOpenOption.APPEND)) {
                Map<String,Object> line = new LinkedHashMap<>();
                line.put("ts", Instant.now().toString());
                line.put("grantId", out.grantId);
                line.put("issuedAt", out.issuedAtEpochMs);
                line.put("expiresAt", out.expiresAtEpochMs);
                line.put("epochId", out.bundle.epochId);
                line.put("treeDepth", out.bundle.treeDepth);
                line.put("namespace", out.bundle.namespace);
                line.put("grantedDs", out.grants.stream()
                        .filter(g->g.startStateB64!=null)
                        .map(g->g.dsId).toArray(String[]::new));
                line.put("coverNodes", nodes.stream().map(n->n.path).toArray(String[]::new));
                w.write(M.writeValueAsString(line));
                w.write('\n');
            }
        } catch (Exception ignore) {
            // 审计失败不影响主流程
        }
    }

    // ---------- SC-PRF 覆盖与派生 ----------
    /** 维护授权叶子，并做兄弟合并，得到最小覆盖节点集合（路径由'0'/'1'组成；root=""不会下发）。 */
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
                            add.add(p.substring(0, L-1)); // parent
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

    static final class ScprfRoots {
        /** JSON 文件存 epoch->root；不存在则生成新根，并持久化。 */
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

    static final class ScprfUtil {
        /** 叶索引：SHA256(namespace||dsId) 取前 16bit；depth<=16 时按位掩码。 */
        static int leafIndexOf(String dsId, int depth, String namespace) {
            byte[] h = sha256((namespace + "|" + dsId).getBytes(StandardCharsets.UTF_8));
            int v = ((h[0] & 0xff) << 8) | (h[1] & 0xff);
            int mask = (1 << depth) - 1;
            return v & mask;
        }
        /** 节点密钥派生：从 sessionRoot 沿 path 前进；'0'→L，'1'→R；K_L=HMAC(K,"L")。 */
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
