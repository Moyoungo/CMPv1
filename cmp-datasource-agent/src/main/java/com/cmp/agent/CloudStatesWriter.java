package com.cmp.agent;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.Base64;
import java.util.Objects;

/**
 * Cloud 状态上报器（兼容旧接口 + HMAC 可选鉴权）
 *
 * 新接口：
 *   publishCut / publishCutB64（推荐）
 * 旧接口（与你的 SegmentManager 保持兼容）：
 *   构造：CloudStatesWriter(Path cloudRoot, String dsId)
 *   方法：putBreak(int v)、putPresent(int v, String nextStartB64, String skB64OrNull)
 *
 * 可选鉴权：
 *   - 通过构造函数传入 secret（非空则启用）；将对请求 body 计算 base64(HmacSHA256(secret, body))
 *     并加到 Header: X-DS-SIG
 */
public class CloudStatesWriter {

    private final String serverUrl;
    private final String defaultDsId;   // 兼容旧接口
    private final String secret;        // 可选 HMAC
    private final HttpClient http = HttpClient.newHttpClient();

    /* ========== 构造 ========== */

    public CloudStatesWriter(String serverUrl) {
        this(serverUrl, null, null);
    }
    public CloudStatesWriter(String serverUrl, String defaultDsId) {
        this(serverUrl, defaultDsId, null);
    }
    public CloudStatesWriter(String serverUrl, String defaultDsId, String secret) {
        this.serverUrl = trim(Objects.requireNonNull(serverUrl, "serverUrl"));
        this.defaultDsId = defaultDsId;
        this.secret = (secret==null || secret.isBlank() ? null : secret);
    }
    public CloudStatesWriter(Path cloudRoot, String defaultDsId) {
        this(cloudRoot.toString(), defaultDsId, null);
    }
    public CloudStatesWriter(Path cloudRoot, String defaultDsId, String secret) {
        this(cloudRoot.toString(), defaultDsId, secret);
    }

    /* ========== 新接口（推荐） ========== */

    public boolean publishCut(String dsId, int version, byte[] skOrNull, byte[] nextStartOrNull, boolean isBreak) {
        String skB64 = (skOrNull == null ? null : Base64.getEncoder().encodeToString(skOrNull));
        String nextB64 = (nextStartOrNull == null ? null : Base64.getEncoder().encodeToString(nextStartOrNull));
        return publishCutB64(dsId, version, skB64, nextB64, isBreak);
    }

    public boolean publishCutB64(String dsId, int version, String skB64OrNull, String nextStartB64OrNull, boolean isBreak) {
        Objects.requireNonNull(dsId, "dsId");
        if (version < 0) throw new IllegalArgumentException("version<0");

        String json = "{"
                + "\"dsId\":\"" + esc(dsId) + "\","
                + "\"version\":" + version + ","
                + "\"skB64\":" + (isBlank(skB64OrNull) ? "null" : "\"" + esc(skB64OrNull) + "\"") + ","
                + "\"nextStartB64\":" + (isBlank(nextStartB64OrNull) ? "null" : "\"" + esc(nextStartB64OrNull) + "\"") + ","
                + "\"break\":" + isBreak + "}";

        HttpRequest.Builder b = HttpRequest.newBuilder()
                .uri(URI.create(serverUrl + "/api/v1/state/publish"))
                .header("Content-Type","application/json");

        if (secret != null) {
            b.header("X-DS-SIG", hmacB64(secret, json));
        }

        HttpRequest req = b.POST(HttpRequest.BodyPublishers.ofString(json, StandardCharsets.UTF_8)).build();
        try {
            HttpResponse<String> resp = http.send(req, HttpResponse.BodyHandlers.ofString());
            int sc = resp.statusCode();
            if (sc == 409) {
                System.err.println("[CloudStatesWriter] publishCut CONFLICT: " + resp.body());
                return false;
            }
            if (sc / 100 != 2) {
                System.err.println("[CloudStatesWriter] publishCut failed: " + sc + " body=" + resp.body());
                return false;
            }
            System.out.println("[CloudStatesWriter] publishCut OK: ds=" + dsId + " v=" + version + " break=" + isBreak);
            return true;
        } catch (Exception e) {
            System.err.println("[CloudStatesWriter] publishCut exception: " + e.getMessage());
            return false;
        }
    }

    /* ========== 旧接口（适配） ========== */

    public void putBreak(int version) {
        ensureDefaultDs();
        publishCutB64(defaultDsId, version, null, null, true);
    }

    public void putPresent(int version, String nextStartStateB64, String skB64OrNull) {
        ensureDefaultDs();
        publishCutB64(defaultDsId, version, emptyToNull(skB64OrNull), emptyToNull(nextStartStateB64), false);
    }

    /* ========== utils ========== */
    private void ensureDefaultDs(){
        if (isBlank(defaultDsId)) {
            throw new IllegalStateException("CloudStatesWriter has no default dsId; use new CloudStatesWriter(url, dsId)");
        }
    }
    private static String esc(String s){ return s.replace("\\","\\\\").replace("\"","\\\""); }
    private static String trim(String s){ return s.endsWith("/") ? s.substring(0, s.length()-1) : s; }
    private static boolean isBlank(String s){ return s==null || s.isBlank(); }
    private static String emptyToNull(String s){ return (s==null || s.isEmpty()) ? null : s; }

    private static String hmacB64(String secret, String msg) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
            return Base64.getEncoder().encodeToString(mac.doFinal(msg.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }
}
