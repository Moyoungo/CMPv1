package com.cmp.agent;

import com.cmp.state.DefaultStateEngine;

import java.net.URI;
import java.net.http.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.util.Base64;

/**
 * 统一的 present / ingest / cut CLI（状态=更新批次 的硬约束）。
 * 变更点：cut 完成后，自动 POST /api/v1/state/publish 把 (dsId,i)->SK_i/nextStart 上报云端。
 */
public final class DsAgentApp {

    public static void main(String[] args) throws Exception {
        String action = prop("action", "");
        if (action.isBlank()) die("action");
        Path leaseRoot = Paths.get(prop("lease.root", "agent-work/lease"));

        switch (action) {
            case "present" -> present(leaseRoot);
            case "ingest"  -> ingest(leaseRoot);
            case "cut"     -> cutAndPublish(leaseRoot);
            default -> { System.err.println("unknown action: " + action); System.exit(2); }
        }
    }

    /* ---------- present ---------- */

    private static void present(Path leaseRoot) throws Exception {
        String dsId = req("ds.id");
        int version = Integer.getInteger("version", -1);
        if (version < 0) die("version");
        byte[] st = b64(req("stateB64"));
        var store = new StateLeaseStore(leaseRoot);
        store.openLease(dsId, st, version);
        System.out.println("present/openLease OK: ds="+dsId+" v="+version);
    }

    /* ---------- ingest ---------- */

    private static void ingest(Path leaseRoot) throws Exception {
        String dsId = req("ds.id");
        String docId = req("doc.id");
        byte[] kDs = b64(req("kds.b64"));
        String serverUrl = req("server.url");
        Path blobRoot = Paths.get(req("blob.root"));
        Path seqRoot  = Paths.get(prop("seq.root","seq"));
        Path ptPath   = Paths.get(req("pt.path"));
        String[] kws  = Arrays.stream(req("kw.list").split(",")).map(String::trim).filter(s->!s.isEmpty()).toArray(String[]::new);
        if (kws.length == 0) die("kw.list");

        var lease = new StateLeaseStore(leaseRoot).getOpenLease(dsId);
        int i = lease.version;
        byte[] st_i = lease.state;

        // 1) blob 加密落盘
        byte[] plaintext = Files.readAllBytes(ptPath);
        new DsBlobWriter(blobRoot).put(kDs, dsId, docId, i, plaintext);

        // 2) 生成并上传索引（vStart=vEnd=i）
        new IndexUploadClient(seqRoot).maskAndUploadFromLease(kDs, dsId, docId, Arrays.asList(kws), lease, serverUrl);

        System.out.println("ingest OK: ds="+dsId+" v="+i+" doc="+docId+" kws="+kws.length);
    }

    /* ---------- cut + publish ---------- */

    private static void cutAndPublish(Path leaseRoot) throws Exception {
        String dsId = req("ds.id");
        boolean isBreak = Boolean.parseBoolean(prop("break","false"));
        String nextStartB64 = prop("nextStartB64", "").trim();
        String skB64 = prop("skB64", "").trim();
        String serverUrl = req("server.url"); // 用于 publish

        var store = new StateLeaseStore(leaseRoot);
        var lease = store.getOpenLease(dsId);
        int i = lease.version;
        byte[] st_i = lease.state;

        byte[] nextStart = null;
        byte[] publishedSk = null;

        if (!nextStartB64.isEmpty()) {
            nextStart = b64(nextStartB64);
            if (!isBreak) {
                String kdsMaybe = prop("kds.b64", "");
                if (!kdsMaybe.isBlank()) {
                    byte[] kDs = b64(kdsMaybe);
                    var engine = new DefaultStateEngine();
                    publishedSk = engine.deriveSk(dsId, i, st_i, nextStart, kDs);
                }
            }
        } else if (!skB64.isEmpty()) {
            byte[] sk_i = b64(skB64);
            byte[] kDs = b64(req("kds.b64"));
            var engine = new DefaultStateEngine();
            nextStart = engine.deriveNextState(dsId, i, st_i, sk_i, kDs);
            if (!isBreak) publishedSk = sk_i;
        } else {
            System.err.println("cut 需要 -DnextStartB64 或 -DskB64 二选一");
            System.exit(2);
        }

        // 关闭租约
        store.closeLease(dsId, nextStart, publishedSk, isBreak);
        System.out.println("cut/closeLease OK: ds="+dsId+" v="+i+" break="+isBreak);

        // 上报状态到云端
        publishState(serverUrl, dsId, i, publishedSk, nextStart, isBreak);
    }

    private static void publishState(String serverUrl, String dsId, int version, byte[] sk, byte[] nextStart, boolean brk) throws Exception {
        HttpClient http = HttpClient.newHttpClient();
        String skB64 = (sk==null? null : Base64.getEncoder().encodeToString(sk));
        String nextB64 = (nextStart==null? null : Base64.getEncoder().encodeToString(nextStart));
        String json = "{\"dsId\":\""+esc(dsId)+"\",\"version\":"+version+","
                + "\"skB64\":" + (skB64==null? "null" : "\""+skB64+"\"") + ","
                + "\"nextStartB64\":" + (nextB64==null? "null" : "\""+nextB64+"\"") + ","
                + "\"break\":" + brk + "}";
        HttpRequest req = HttpRequest.newBuilder()
                .uri(URI.create(trimEnd(serverUrl) + "/api/v1/state/publish"))
                .header("Content-Type","application/json")
                .POST(HttpRequest.BodyPublishers.ofString(json, StandardCharsets.UTF_8))
                .build();
        HttpResponse<String> resp = http.send(req, HttpResponse.BodyHandlers.ofString());
        if (resp.statusCode()/100 != 2) {
            System.err.println("WARN: publish state failed: " + resp.statusCode() + " " + resp.body());
        } else {
            System.out.println("publish state OK: ds="+dsId+" v="+version+" break="+brk);
        }
    }

    /* ---------- utils ---------- */
    private static String req(String k){ String v = System.getProperty(k); if (v==null || v.isBlank()){ System.err.println("缺少参数 -D"+k); System.exit(2);} return v; }
    private static String prop(String k, String def){ String v = System.getProperty(k); return (v==null? def : v); }
    private static byte[] b64(String s){ return Base64.getDecoder().decode(s); }
    private static String esc(String s){ return s.replace("\\","\\\\").replace("\"","\\\""); }
    private static String trimEnd(String s){ return s.endsWith("/") ? s.substring(0,s.length()-1) : s; }
    private static void die(String k){ System.err.println("缺少参数 -D"+k); System.exit(2); }
}
