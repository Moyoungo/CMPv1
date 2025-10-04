package com.cmp.client;

import com.cmp.state.DefaultStateEngine;
import com.cmp.state.StateEngine;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;

import java.util.ArrayList;
import java.util.Base64;
import java.util.List;

/**
 * 驱动客户端从 CMP 获取授权（grant），再到 Cloud 查询并按状态机推导下一状态。
 * 所有 HTTP 调用统一通过 postJson(...) 包装，捕获受检异常并转成运行时异常，避免编译期报错。
 */
public final class ClientStateDriver {

    private static final ObjectMapper M = new ObjectMapper();

    private final String cmpBase;
    private final String cloudBase;
    private final StateEngine engine = new DefaultStateEngine();

    public ClientStateDriver(String cmpBase, String cloudBase) {
        // 去掉末尾的 /
        this.cmpBase = cmpBase.endsWith("/") ? cmpBase.substring(0, cmpBase.length() - 1) : cmpBase;
        this.cloudBase = cloudBase.endsWith("/") ? cloudBase.substring(0, cloudBase.length() - 1) : cloudBase;
    }

    public static final class Result {
        public final List<byte[]> states = new ArrayList<>();
        public final List<byte[]> sks = new ArrayList<>();
        public int lastVersion = -1;
        public boolean hitBreak = false;
    }

    public Result run(String clientId, String dsId, int startVersion) {
        // 1) 请求 grant
        ObjectNode req = M.createObjectNode();
        req.put("clientId", clientId);

        ArrayNode arr = M.createArrayNode();
        ObjectNode item = M.createObjectNode();
        item.put("dsId", dsId);
        item.put("startVersion", startVersion);
        arr.add(item);
        req.set("requests", arr);

        JsonNode grant = postJson(cmpBase + "/grant", toJson(req));

        // 2) 校验签名（你项目里已有的工具类）
        if (!GrantVerifier.verify(grant)) {
            throw new IllegalStateException("grant response signature verify failed");
        }

        // 3) 取关键信息
        String grantId = grant.path("grantId").asText();
        String aggKeyB64 = grant.path("aggKeyB64").asText();

        JsonNode grantItem = null;
        for (JsonNode gi : grant.path("grants")) {
            if (dsId.equals(gi.path("dsId").asText())) {
                grantItem = gi;
                break;
            }
        }
        if (grantItem == null) {
            throw new IllegalStateException("no grant item for ds " + dsId);
        }

        String startStateB64 = grantItem.path("startStateB64").asText(null);
        if (startStateB64 == null) {
            throw new IllegalStateException("no startState for version " + startVersion);
        }
        String maskedKdsB64 = grantItem.path("maskedKdsB64").asText();

        // capB64 优先从 capB64List 里取；如果服务器返回的是明文 caps，也做个兜底把对象整体 base64 一下
        String capB64 = null;
        if (grant.has("capB64List")) {
            for (JsonNode capPackB64 : grant.path("capB64List")) {
                JsonNode pack = fromBase64Json(capPackB64.asText());
                if (dsId.equals(pack.path("cap").path("dsId").asText())) {
                    capB64 = capPackB64.asText();
                    break;
                }
            }
        }
        if (capB64 == null && grant.has("caps")) { // 兜底：有的实现返回明文 caps
            for (JsonNode capObj : grant.path("caps")) {
                // 直接把对象整体 base64（如果你的服务端严格要求 pack 格式，请保持用 capB64List）
                capB64 = Base64.getEncoder().encodeToString(capObj.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8));
                break;
            }
        }
        if (capB64 == null) {
            throw new IllegalStateException("no cap for ds " + dsId);
        }

        // 4) 解包 kds
        byte[] kds = KdsUnwrapper.unwrap(aggKeyB64, grantId, dsId, maskedKdsB64);
        if (kds.length != 32) {
            throw new IllegalStateException("k_ds length != 32");
        }

        // 5) 循环按版本查询云端并推导状态
        Result r = new Result();
        byte[] st = Base64.getDecoder().decode(startStateB64);
        int i = startVersion;

        while (true) {
            ObjectNode sreq = M.createObjectNode();
            sreq.put("dsId", dsId);
            sreq.put("version", i);
            sreq.put("clientId", clientId);
            sreq.put("capB64", capB64);

            // 按你当前的 Cloud 接口路径来；如仍 404，请核对 controller 的实际映射
            JsonNode sresp = postJson(cloudBase + "/search/byTagAuth", toJson(sreq));

            String skB64 = sresp.path("skB64").asText(null);
            if (skB64 == null || "null".equals(skB64)) {
                r.hitBreak = true;
                r.lastVersion = i;
                r.states.add(st);
                break;
            }

            byte[] sk = Base64.getDecoder().decode(skB64);
            r.sks.add(sk);
            r.states.add(st);

            // 推导下一状态
            st = engine.deriveNextState(dsId, i, st, sk, kds);
            i++;
        }

        return r;
    }

    /* -------------------- 工具方法：统一处理受检异常 -------------------- */

    private static JsonNode postJson(String url, String jsonBody) {
        try {
            System.out.println("POST " + url);
            return HttpJson.postJson(url, jsonBody);
        } catch (Exception e) {
            // 统一把受检异常转成运行时异常，避免编译器再报“未处理的异常”
            throw new IllegalStateException("HTTP call failed: " + url + " -> " + e.getMessage(), e);
        }
    }

    private static String toJson(JsonNode node) {
        try {
            return M.writeValueAsString(node);
        } catch (Exception e) {
            throw new IllegalStateException("Serialize JSON failed: " + e.getMessage(), e);
        }
    }

    private static JsonNode fromBase64Json(String b64) {
        try {
            byte[] raw = Base64.getDecoder().decode(b64);
            return M.readTree(raw);
        } catch (Exception e) {
            throw new IllegalStateException("Decode base64 JSON failed: " + e.getMessage(), e);
        }
    }
}
