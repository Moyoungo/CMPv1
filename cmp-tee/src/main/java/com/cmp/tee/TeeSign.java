package com.cmp.tee;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;

import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.util.Base64;
import java.util.Iterator;
import java.util.Map;
import java.util.TreeMap;

/** Canonical JSON + Ed25519 sign/verify used by TEE. */
public final class TeeSign {
    private static final ObjectMapper M = new ObjectMapper();

    private TeeSign() {}

    /** Deterministic JSON: sort object keys, keep array order, then serialize to bytes. */
    public static byte[] canonical(JsonNode node) throws Exception {
        JsonNode sorted = sort(node);
        return M.writeValueAsBytes(sorted);
    }

    /** Recursively sort object keys; arrays keep order. */
    private static JsonNode sort(JsonNode node) {
        if (node.isObject()) {
            ObjectNode on  = (ObjectNode) node;
            ObjectNode out = JsonNodeFactory.instance.objectNode();
            Map<String, JsonNode> tm = new TreeMap<>();
            Iterator<Map.Entry<String, JsonNode>> it = on.fields();
            while (it.hasNext()) {
                Map.Entry<String, JsonNode> e = it.next();
                tm.put(e.getKey(), sort(e.getValue()));
            }
            for (Map.Entry<String, JsonNode> e : tm.entrySet()) {
                out.set(e.getKey(), e.getValue());
            }
            return out;
        } else if (node.isArray()) {
            ArrayNode arr    = (ArrayNode) node;
            ArrayNode outArr = JsonNodeFactory.instance.arrayNode();
            for (int i = 0; i < arr.size(); i++) {
                outArr.add(sort(arr.get(i)));
            }
            return outArr;
        } else {
            return node;
        }
    }

    /** Ed25519 sign canonical bytes; return base64 signature. */
    public static String signB64(PrivateKey sk, JsonNode payload) throws Exception {
        byte[] msg = canonical(payload);
        Signature s = Signature.getInstance("Ed25519");
        s.initSign(sk);
        s.update(msg);
        return Base64.getEncoder().encodeToString(s.sign());
    }

    /** Verify Ed25519 base64 signature against canonical bytes. */
    public static boolean verify(PublicKey pk, JsonNode payload, String sigB64) throws Exception {
        byte[] msg = canonical(payload);
        Signature s = Signature.getInstance("Ed25519");
        s.initVerify(pk);
        s.update(msg);
        return s.verify(Base64.getDecoder().decode(sigB64));
    }
}
