package com.cmp.agent;

import java.net.URI;
import java.net.http.*;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

/**
 * 用法示例：
 *  java -cp target/*.jar com.cmp.agent.StatePublisherCli \
 *    -Dserver.url=http://127.0.0.1:8080 \
 *    -Dds.id=DS1 -Dversion=123 \
 *    -Dsk.b64=BASE64_SK123 -DnextStart.b64=BASE64_ST124 -Dbreak=false
 */
public final class StatePublisherCli {

    public static void main(String[] args) throws Exception {
        String server = req("server.url");
        String dsId   = req("ds.id");
        int version   = Integer.getInteger("version", -1);
        if (version < 0) die("version");

        String skB64  = opt("sk.b64");
        String nextB64= opt("nextStart.b64");
        boolean brk   = Boolean.parseBoolean(optDef("break","false"));

        String json = "{"
                + "\"dsId\":\""+esc(dsId)+"\","
                + "\"version\":"+version+","
                + "\"skB64\":" + (skB64==null? "null" : "\""+esc(skB64)+"\"") + ","
                + "\"nextStartB64\":" + (nextB64==null? "null" : "\""+esc(nextB64)+"\"") + ","
                + "\"break\":" + brk + "}";

        HttpRequest req = HttpRequest.newBuilder()
                .uri(URI.create(trim(server) + "/api/v1/state/publish"))
                .header("Content-Type","application/json")
                .POST(HttpRequest.BodyPublishers.ofString(json, StandardCharsets.UTF_8))
                .build();
        HttpClient http = HttpClient.newHttpClient();
        HttpResponse<String> resp = http.send(req, HttpResponse.BodyHandlers.ofString());
        System.out.println("publish resp: " + resp.statusCode() + " " + resp.body());
    }

    private static String req(String k){ String v=System.getProperty(k); if(v==null||v.isBlank()) die(k); return v; }
    private static String opt(String k){ String v=System.getProperty(k); return (v==null||v.isBlank())? null : v; }
    private static String optDef(String k,String d){ String v=System.getProperty(k); return (v==null||v.isBlank())? d : v; }
    private static void die(String k){ System.err.println("缺少 -D"+k); System.exit(2); }
    private static String trim(String s){ return s.endsWith("/")? s.substring(0,s.length()-1):s; }
    private static String esc(String s){ return s.replace("\\","\\\\").replace("\"","\\\""); }
}
