package com.cmp.cloud.cap;

import com.cmp.cloud.cap.CapModels.CapContext;
import com.cmp.cloud.cap.CapModels.CapPayload;
import com.fasterxml.jackson.databind.ObjectMapper;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Base64;

public class CapSigner {
    private final byte[] secret;
    private final ObjectMapper om = new ObjectMapper();

    public CapSigner(String secret){ this.secret = secret.getBytes(StandardCharsets.UTF_8); }

    private static String b64url(byte[] b){ return Base64.getUrlEncoder().withoutPadding().encodeToString(b); }
    private static byte[] unb64url(String s){ return Base64.getUrlDecoder().decode(s); }

    public String issue(CapPayload p) throws Exception {
        String header = "{\"alg\":\"HS256\",\"typ\":\"CMP\"}";
        String payload = om.writeValueAsString(p);
        String hp = b64url(header.getBytes(StandardCharsets.UTF_8)) + "." + b64url(payload.getBytes(StandardCharsets.UTF_8));
        String sig = b64url(hmac(hp.getBytes(StandardCharsets.UTF_8)));
        return hp + "." + sig;
    }

    public CapContext verify(String token) throws Exception {
        String[] parts = token.split("\\.");
        if (parts.length != 3) throw new IllegalArgumentException("bad token format");
        String hp = parts[0] + "." + parts[1];
        byte[] expected = hmac(hp.getBytes(StandardCharsets.UTF_8));
        byte[] got = unb64url(parts[2]);
        // 常量时间比较
        if (!slowEq(expected, got)) throw new SecurityException("bad signature");

        byte[] payloadBytes = unb64url(parts[1]);
        CapPayload p = om.readValue(payloadBytes, CapPayload.class);
        long now = Instant.now().getEpochSecond();
        if (p.exp <= now) throw new SecurityException("cap expired");
        if (p.clientId == null || p.ds == null || p.starts == null) throw new SecurityException("cap fields missing");
        return new CapContext(p);
    }

    private byte[] hmac(byte[] msg) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(secret, "HmacSHA256"));
        return mac.doFinal(msg);
    }

    private static boolean slowEq(byte[] a, byte[] b){
        if (a.length != b.length) return false;
        int r = 0; for (int i=0;i<a.length;i++) r |= (a[i]^b[i]); return r==0;
    }
}
