package com.cmp.cloud.auth;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.*;
import java.time.Instant;
import java.util.Base64;
import java.util.Objects;


@Component
public class CapVerifier {

    private static final Logger log = LoggerFactory.getLogger(CapVerifier.class);
    private static final ObjectMapper CANON = new ObjectMapper().configure(SerializationFeature.ORDER_MAP_ENTRIES_BY_KEYS, true);

    @Value("${cmp.auth.sigAlg:Ed25519}")
    private String defaultSigAlg;

    @Value("${cmp.auth.pubkey.b64:}")
    private String configuredPubkeyB64;

    @Value("${cmp.auth.replay.root:replay-cache}")
    private String replayRoot;

    public static final class Result {
        public final boolean ok;
        public final String reason;
        public final JsonNode cap;
        public Result(boolean ok, String reason, JsonNode cap){ this.ok=ok; this.reason=reason; this.cap=cap; }
        public static Result ok(JsonNode cap){ return new Result(true, "OK", cap); }
        public static Result fail(String r){ return new Result(false, r, null); }
    }

    public Result verify(byte[] packBytes, String expectDsId, String expectClientId) {
        try {
            JsonNode pack = CANON.readTree(packBytes);
            JsonNode cap = pack.get("cap");
            if (cap == null || cap.isNull()) return Result.fail("cap missing");

            String sigAlg = text(pack, "sigAlg", defaultSigAlg).trim();
            String sigB64 = text(pack, "sigB64", null);
            if (sigB64 == null || sigB64.isEmpty()) return Result.fail("sig missing");

            String dsId = text(cap, "dsId", null);
            String clientId = text(cap, "clientId", null);
            if (!Objects.equals(dsId, expectDsId)) return Result.fail("dsId mismatch");
            if (!Objects.equals(clientId, expectClientId)) return Result.fail("clientId mismatch");

            long now = System.currentTimeMillis();
            long notBefore = longVal(cap, "notBefore", 0);
            long notAfter  = longVal(cap, "notAfter", Long.MAX_VALUE);
            if (now < notBefore) return Result.fail("cap not active yet");
            if (now > notAfter)  return Result.fail("cap expired");

            String capId = text(cap, "capId", null);
            if (capId == null || capId.isEmpty()) return Result.fail("capId missing");


            if (isReplayed(dsId, capId, notAfter)) return Result.fail("replayed capId");

            // 准备公钥
            String pubB64 = (configuredPubkeyB64 != null && !configuredPubkeyB64.isBlank())
                    ? configuredPubkeyB64
                    : text(pack, "cmpPublicKeyB64", null);
            if (pubB64 == null || pubB64.isBlank()) return Result.fail("public key missing");
            PublicKey pub = parsePublicKey(sigAlg, Base64.getDecoder().decode(pubB64));


            byte[] canonical = CANON.writeValueAsBytes(cap);

            // 验签
            Signature verifier = Signature.getInstance(sigAlg);
            verifier.initVerify(pub);
            verifier.update(canonical);
            boolean ok = verifier.verify(Base64.getDecoder().decode(sigB64));
            if (!ok) return Result.fail("signature invalid");


            markUsed(dsId, capId, notAfter);

            return Result.ok(cap);
        } catch (Exception e) {
            log.warn("cap verify error: {}", e.toString(), e);
            return Result.fail("exception: " + e.getMessage());
        }
    }

    // ---------- helpers ----------

    private static String text(JsonNode n, String f, String def){
        JsonNode v = n.get(f);
        return (v==null || v.isNull()) ? def : v.asText(def);
    }
    private static long longVal(JsonNode n, String f, long def){
        JsonNode v = n.get(f);
        return (v==null || v.isNull()) ? def : v.asLong(def);
    }

    private PublicKey parsePublicKey(String sigAlg, byte[] x509) throws Exception {
        if ("Ed25519".equalsIgnoreCase(sigAlg)) {
            KeyFactory kf = KeyFactory.getInstance("Ed25519");
            return kf.generatePublic(new X509EncodedKeySpec(x509));
        } else if ("SHA256withECDSA".equalsIgnoreCase(sigAlg)) {
            KeyFactory kf = KeyFactory.getInstance("EC");
            return kf.generatePublic(new X509EncodedKeySpec(x509));
        } else {
            throw new IllegalArgumentException("unsupported sigAlg: " + sigAlg);
        }
    }

    private boolean isReplayed(String dsId, String capId, long notAfter) {
        try {
            Path dir = Paths.get(replayRoot).resolve(safe(dsId));
            Files.createDirectories(dir);
            Path f = dir.resolve(safe(capId) + ".used");
            if (Files.exists(f)) {

                long exp = Long.parseLong(Files.readString(f, StandardCharsets.UTF_8).trim());
                if (System.currentTimeMillis() <= exp) return true;
            }
            return false;
        } catch (Exception e) {
            return false;
        }
    }

    private void markUsed(String dsId, String capId, long notAfter) {
        try {
            Path dir = Paths.get(replayRoot).resolve(safe(dsId));
            Files.createDirectories(dir);
            Path f = dir.resolve(safe(capId) + ".used");
            Files.writeString(f, Long.toString(notAfter), StandardCharsets.UTF_8,
                    StandardOpenOption.CREATE, StandardOpenOption.TRUNCATE_EXISTING, StandardOpenOption.WRITE);
        } catch (Exception ignore) {}
    }

    private static String safe(String s){
        StringBuilder sb = new StringBuilder(s.length());
        for (char c: s.toCharArray()){
            if (Character.isLetterOrDigit(c) || c=='_'||c=='-') sb.append(c);
            else sb.append('_');
        }
        return sb.toString();
    }
}
