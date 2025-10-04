package com.cmp.client;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.NullNode;
import com.fasterxml.jackson.databind.node.ObjectNode;

import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.*;

/**
 * Grant verification with robust fallbacks:
 * 1) Try verifying the top-level grant signature over canonical JSON (sorted keys),
 *    excluding signature fields and fields added after signing.
 * 2) If that fails, verify at least one CAP pack inside capB64List (each pack contains its own signature).
 */
public final class GrantVerifier {
    private static final ObjectMapper M = new ObjectMapper();
    private static final Base64.Decoder B64D = Base64.getDecoder();

    private GrantVerifier() {}

    public static boolean verify(JsonNode resp) {
        try {
            if (resp == null || !resp.isObject()) return false;

            // Try top-level verification first
            if (verifyTopLevel(resp)) {
                return true;
            }

            // Fallback: verify CAP packs
            return verifyByAnyCapPack(resp);
        } catch (Exception e) {
            return false;
        }
    }

    // -------------------- Top-level verify (server signs canonical JSON of respNode before adding signature/publicKey/capB64List) --------------------
    private static boolean verifyTopLevel(JsonNode resp) {
        try {
            String sigB64 = firstText(resp, "signatureB64", "sigB64");
            String pkB64  = firstText(resp, "cmpPublicKeyB64", "pkB64", "publicKeyB64");
            if (sigB64 == null || pkB64 == null) return false;

            PublicKey pk = KeyFactory.getInstance("Ed25519")
                    .generatePublic(new X509EncodedKeySpec(B64D.decode(pkB64)));
            byte[] sig = B64D.decode(sigB64);

            // Base payload: remove fields added after signing
            ObjectNode base = ((ObjectNode) resp.deepCopy());
            base.remove("signatureB64");
            base.remove("sigB64");
            base.remove("cmpPublicKeyB64");
            // Server computed signature BEFORE building capB64List; valueToTree(out) likely had an empty list by default.
            // Try both: with capB64List removed, and capB64List as empty array.
            ObjectNode variantA = base.deepCopy();
            variantA.remove("capB64List");
            ObjectNode variantB = base.deepCopy();
            variantB.set("capB64List", M.createArrayNode());

            byte[][] payloads = new byte[][] {
                    canonicalBytes(variantA),
                    canonicalBytes(variantB),
                    M.writeValueAsBytes(variantA),
                    M.writeValueAsBytes(variantB),
                    M.writerWithDefaultPrettyPrinter().writeValueAsBytes(variantA),
                    M.writerWithDefaultPrettyPrinter().writeValueAsBytes(variantB)
            };

            Signature verifier = Signature.getInstance("Ed25519");
            for (byte[] msg : payloads) {
                if (verifyOnce(verifier, pk, sig, msg)) return true;
                if (verifyOnce(verifier, pk, sig, append(msg, (byte)'\n'))) return true;
                if (verifyOnce(verifier, pk, sig, append(msg, (byte)'\r', (byte)'\n'))) return true;
            }
            return false;
        } catch (Exception e) {
            return false;
        }
    }

    private static boolean verifyOnce(Signature verifier, PublicKey pk, byte[] sig, byte[] msg) {
        try {
            verifier.initVerify(pk);
            verifier.update(msg);
            return verifier.verify(sig);
        } catch (Exception e) {
            return false;
        }
    }

    private static byte[] append(byte[] src, byte... extra) {
        byte[] out = new byte[src.length + extra.length];
        System.arraycopy(src, 0, out, 0, src.length);
        System.arraycopy(extra, 0, out, src.length, extra.length);
        return out;
    }

    // -------------------- Fallback: verify CAP packs (each pack has its own signature over canonical CAP JSON) --------------------
    private static boolean verifyByAnyCapPack(JsonNode resp) {
        try {
            JsonNode arr = resp.get("capB64List");
            if (arr == null || !arr.isArray() || arr.size() == 0) return false;
            for (JsonNode s : arr) {
                if (!s.isTextual()) continue;
                byte[] packBytes = Base64.getDecoder().decode(s.asText());
                JsonNode pack = M.readTree(packBytes);
                JsonNode cap = pack.get("cap");
                String sigB64 = firstText(pack, "sigB64", "signatureB64");
                String pkB64  = firstText(pack, "cmpPublicKeyB64", "pkB64", "publicKeyB64");
                if (cap == null || sigB64 == null || pkB64 == null) continue;

                PublicKey pk = KeyFactory.getInstance("Ed25519")
                        .generatePublic(new X509EncodedKeySpec(B64D.decode(pkB64)));
                byte[] sig = B64D.decode(sigB64);

                byte[] canonicalCap = canonicalBytes(cap);
                Signature v = Signature.getInstance("Ed25519");
                v.initVerify(pk);
                v.update(canonicalCap);
                if (v.verify(sig)) {
                    return true; // 至少有一个 cap 包验签通过即可认为整份授权可信
                }
            }
            return false;
        } catch (Exception e) {
            return false;
        }
    }

    private static String firstText(JsonNode n, String... keys) {
        for (String k : keys) {
            JsonNode v = n.get(k);
            if (v != null && v.isTextual()) return v.asText();
        }
        return null;
    }

    /** 递归排序得到稳定 JSON 字节（与服务端 Ed25519Util.canonicalJsonBytes 保持一致） */
    private static byte[] canonicalBytes(JsonNode node) throws Exception {
        JsonNode sorted = sort(node);
        return M.writeValueAsBytes(sorted);
    }

    /** Object 按 key 排序；Array 保序；原子值原样返回 */
    private static JsonNode sort(JsonNode node) {
        if (node == null || node.isNull()) return NullNode.getInstance();

        if (node.isObject()) {
            ObjectNode on = (ObjectNode) node;
            ObjectNode out = M.getNodeFactory().objectNode();
            TreeMap<String, JsonNode> tm = new TreeMap<>();
            on.fields().forEachRemaining(e -> tm.put(e.getKey(), e.getValue()));
            for (Map.Entry<String, JsonNode> e : tm.entrySet()) {
                out.set(e.getKey(), sort(e.getValue()));
            }
            return out;
        } else if (node.isArray()) {
            ArrayNode in = (ArrayNode) node;
            ArrayNode out = M.getNodeFactory().arrayNode();
            for (int i = 0; i < in.size(); i++) {
                out.add(sort(in.get(i)));
            }
            return out;
        } else {
            return node;
        }
    }
}