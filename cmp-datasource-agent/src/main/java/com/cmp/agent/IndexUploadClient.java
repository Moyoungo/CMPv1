package com.cmp.agent;

import com.cmp.index.BucketKeyDerivation;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.io.FileInputStream;
import java.io.OutputStream;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.*;

/**
 * 数据源侧：按 (Kw, ST) 生成 (l,d) 并上传到云端（按“关键字 + 状态”分段）。
 *
 * 提供三个入口以适配不同调用：
 *  1) maskAndUploadFromLease(byte[] kDs, String dsId, String docId, List<String> kws)
 *  2) maskAndUploadFromLease(byte[] kDs, String dsId, String docId, List<String> kws, Path leaseRoot, String serverUrl)
 *  3) maskAndUploadFromLease(byte[] kDs, String dsId, String docId, List<String> kws, StateLeaseStore.Lease lease, String serverUrl)  ← 你现在用的
 *
 * 说明：
 *  - 先跑通：暂用 Kw = HMAC(kDs, w)（演示 PRF），生产替换为 Kw = PRF(Ksrc, w)。
 *  - ST 的来源：优先从租约文件 {leaseRoot}/lease-<ds>.properties 读 stateB64；否则回退 -Dstate.b64。
 */
public class IndexUploadClient {

    private final Path seqRoot; // 备用的默认根目录

    public IndexUploadClient(Path seqRoot) {
        this.seqRoot = seqRoot;
    }

    /* ---------------- 公共入口（3 个重载） ---------------- */

    /** 4 参：使用 -Dserver.url，leaseRoot 用构造器的 seqRoot */
    public void maskAndUploadFromLease(byte[] kDs, String dsId, String docId, List<String> kws) throws Exception {
        String serverUrl = System.getProperty("server.url", "http://127.0.0.1:7070");
        maskAndUploadFromLease(kDs, dsId, docId, kws, this.seqRoot, serverUrl);
    }

    /** 6 参（Path 版）：与服务器地址/租约目录明确传入 */
    public void maskAndUploadFromLease(byte[] kDs,
                                       String dsId,
                                       String docId,
                                       List<String> kws,
                                       Path leaseRoot,
                                       String serverUrl) throws Exception {
        Objects.requireNonNull(kDs, "kDs");
        Objects.requireNonNull(dsId, "dsId");
        Objects.requireNonNull(docId, "docId");
        Objects.requireNonNull(kws,  "kws");
        Objects.requireNonNull(leaseRoot,  "leaseRoot");
        Objects.requireNonNull(serverUrl,  "serverUrl");

        // 1) 读取本批状态 ST（优先租约文件 stateB64）
        byte[] ST = readStateFromLease(leaseRoot, dsId);
        if (ST == null) {
            String stB64 = System.getProperty("state.b64");
            if (stB64 == null || stB64.isEmpty()) {
                throw new IllegalStateException("缺少状态：lease 文件与 -Dstate.b64 均未提供");
            }
            ST = Base64.getDecoder().decode(stB64);
        }

        // 2) 服务器 endpoint
        URL endpoint = new URL(trimEnd(serverUrl) + "/api/v1/bucket/index/upload");

        // 3) 逐关键词构建并上传（演示：每词仅写一条 t=0；多命中文档时循环 t=0,1,2,... 追加 entries 即可）
        for (String w : kws) {
            if (w == null || w.isBlank()) continue;

            // 3.1 Demo：Kw = HMAC(kDs, w) —— 生产改为 Kw = PRF(Ksrc, w)
            byte[] Kw = hmac(kDs, w.getBytes(StandardCharsets.UTF_8));

            // 3.2 UT/K1/K2
            byte[] UT = BucketKeyDerivation.ut(Kw, ST);
            byte[] K1 = BucketKeyDerivation.k1(Kw, ST);
            byte[] K2 = BucketKeyDerivation.k2(Kw, ST);

            // 3.3 t=0：生成 (l,d)
            int t = 0;
            byte[] l = BucketKeyDerivation.label(K1, t);
            byte[] mask = BucketKeyDerivation.docMask(K2, t);
            byte[] d = xor(docId.getBytes(StandardCharsets.UTF_8), mask);

            // 3.4 组装 JSON 并上传
            String payload = toUploadPayload(dsId, UT, List.of(new Entry(b64(l), b64(d))));
            postJson(endpoint, payload);
        }
    }

    /** 6 参（Lease 版）：与你的 DsAgentApp 调用完全一致 */
    public void maskAndUploadFromLease(byte[] kDs,
                                       String dsId,
                                       String docId,
                                       List<String> kws,
                                       StateLeaseStore.Lease lease,
                                       String serverUrl) throws Exception {
        Path root = leaseRootOf(lease);                  // 尝试从 Lease 中取到根目录
        if (root == null) root = this.seqRoot;           // 兜底
        maskAndUploadFromLease(kDs, dsId, docId, kws, root, serverUrl);
    }

    /* ---------------- 内部实现与工具 ---------------- */

    /** 从 {leaseRoot}/lease-<safe(dsId)>.properties 读取 stateB64 */
    private static byte[] readStateFromLease(Path leaseRoot, String dsId){
        try {
            Path p = leaseRoot.resolve("lease-" + safe(dsId) + ".properties");
            if (!Files.isReadable(p)) return null;
            Properties props = new Properties();
            try (FileInputStream in = new FileInputStream(p.toFile())) { props.load(in); }
            String stB64 = props.getProperty("stateB64", "").trim();
            if (stB64.isEmpty()) return null;
            return Base64.getDecoder().decode(stB64);
        } catch (Exception e){
            return null;
        }
    }

    /** 从 Lease 对象尽力提取根目录 Path（支持常见命名：root / getRoot / dir / getDir / leaseRoot / getLeaseRoot / path / getPath） */
    private static Path leaseRootOf(StateLeaseStore.Lease lease){
        if (lease == null) return null;
        // 1) 常见 getter
        String[] methods = {"getRoot","root","getDir","dir","getLeaseRoot","leaseRoot","getPath","path"};
        for (String m : methods) {
            try {
                Method mm = lease.getClass().getMethod(m);
                Object v = mm.invoke(lease);
                if (v instanceof Path) return (Path) v;
            } catch (Exception ignore) {}
        }
        // 2) 常见字段
        String[] fields = {"root","dir","leaseRoot","path"};
        for (String f : fields) {
            try {
                Field ff = lease.getClass().getDeclaredField(f);
                ff.setAccessible(true);
                Object v = ff.get(lease);
                if (v instanceof Path) return (Path) v;
            } catch (Exception ignore) {}
        }
        return null;
    }

    private static final class Entry {
        final String lB64; final String dB64;
        Entry(String l, String d){ this.lB64 = l; this.dB64 = d; }
    }

    private static String toUploadPayload(String dsId, byte[] UT, List<Entry> entries){
        StringBuilder sb = new StringBuilder(256);
        sb.append("{\"dsId\":\"").append(esc(dsId)).append("\",");
        sb.append("\"utB64\":\"").append(b64(UT)).append("\",");
        sb.append("\"entries\":[");
        for (int i=0;i<entries.size();i++){
            if (i>0) sb.append(',');
            Entry e = entries.get(i);
            sb.append("{\"lB64\":\"").append(e.lB64).append("\",\"dB64\":\"").append(e.dB64).append("\"}");
        }
        sb.append("]}");
        return sb.toString();
    }

    private static void postJson(URL url, String payload) throws Exception {
        HttpURLConnection c = (HttpURLConnection) url.openConnection();
        c.setRequestMethod("POST");
        c.setDoOutput(true);
        c.setRequestProperty("Content-Type","application/json; charset=utf-8");
        try (OutputStream os = c.getOutputStream()){
            os.write(payload.getBytes(StandardCharsets.UTF_8));
        }
        int code = c.getResponseCode();
        if (code/100 != 2) throw new RuntimeException("上传索引失败: HTTP " + code + " -> " + url);
        c.disconnect();
    }

    private static byte[] xor(byte[] a, byte[] b){
        byte[] out = new byte[a.length];
        for (int i=0;i<a.length;i++) out[i] = (byte)(a[i] ^ b[i % b.length]);
        return out;
    }

    private static String b64(byte[] x){ return Base64.getEncoder().encodeToString(x); }
    private static String esc(String s){ return s.replace("\\","\\\\").replace("\"","\\\""); }
    private static String trimEnd(String s){ return s.endsWith("/")? s.substring(0,s.length()-1): s; }

    private static byte[] hmac(byte[] key, byte[] msg) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(key, "HmacSHA256"));
        return mac.doFinal(msg);
    }

    /** 只在构造租约文件名时使用，避免奇怪字符 */
    private static String safe(String s){
        StringBuilder sb = new StringBuilder(s.length());
        for (char c: s.toCharArray()){
            if (Character.isLetterOrDigit(c) || c=='-' || c=='_') sb.append(c);
            else sb.append('_');
        }
        return sb.toString();
    }
}
