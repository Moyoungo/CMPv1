package com.cmp.client;

import com.cmp.client.KeyDeriverScprf;
import com.cmp.protocol.dto.ScprfGrantResponse;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;

public class HttpSmokeTest {
    public static void main(String[] args) throws Exception {
        // 按你实际端口改；你现在跑的是 CmpScprfServiceApp，所以路由带 /scprf
        String base = "http://localhost:6060";

        HttpClient cli = HttpClient.newHttpClient();

        // 1) 健康检查 —— /health/scprf
        HttpRequest get = HttpRequest.newBuilder(URI.create(base + "/health/scprf")).GET().build();
        HttpResponse<String> getResp = cli.send(get, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
        System.out.println("GET /health/scprf -> " + getResp.statusCode());
        System.out.println(getResp.body());

        // 2) 授权 —— 一次请求 0/1/9/10 四条，便于对比“起点/非起点”
        String json = """
{
  "clientId": "C1",
  "requests": [
    { "dsId": "DS1", "startVersion": 0 },
    { "dsId": "DS1", "startVersion": 1 },
    { "dsId": "DS1", "startVersion": 9 },
    { "dsId": "DS1", "startVersion": 10 }
  ]
}
""";

        System.out.println("\nRequest JSON:\n" + json);

        HttpRequest post = HttpRequest.newBuilder(URI.create(base + "/api/v1/cmp/grant/scprf"))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(json, StandardCharsets.UTF_8))
                .build();
        HttpResponse<String> postResp = cli.send(post, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
        System.out.println("\nPOST /api/v1/cmp/grant/scprf -> " + postResp.statusCode());
        System.out.println(postResp.body());

        // 3) 解析响应并从 bundle 派生 DS1 的 k_ds（验证 SC-PRF 是否工作）
        ObjectMapper om = new ObjectMapper();
        ScprfGrantResponse resp = om.readValue(postResp.body(), ScprfGrantResponse.class);

        KeyDeriverScprf kd = new KeyDeriverScprf(resp.bundle);
        byte[] kds = kd.deriveKds("DS1");
        System.out.println("\nDerived k_ds(DS1) = " + (kds == null ? "null" : (kds.length + " bytes")));
    }
}
