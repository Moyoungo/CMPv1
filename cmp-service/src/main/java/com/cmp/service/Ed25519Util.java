package com.cmp.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.Iterator;
import java.util.Map;
import java.util.TreeMap;

/** Utilities for Ed25519 keys and canonical JSON. */
final class Ed25519Util {
    private Ed25519Util() {}

    /** Return canonical, deterministically-serialized JSON bytes (sorted object keys, arrays preserved order). */
    static byte[] canonicalJsonBytes(ObjectMapper M, JsonNode node) throws Exception {
        JsonNode sorted = sort(node);
        return M.writeValueAsBytes(sorted);
    }

    /** Sort object keys recursively. */
    private static JsonNode sort(JsonNode node) {
        if (node.isObject()) {
            ObjectNode on = (ObjectNode) node;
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
            ArrayNode arr = (ArrayNode) node;
            ArrayNode outArr = JsonNodeFactory.instance.arrayNode();
            for (int i = 0; i < arr.size(); i++) {
                outArr.add(sort(arr.get(i)));
            }
            return outArr;
        } else {
            return node;
        }
    }

    /** Load Ed25519 keypair from JSON file if present; otherwise create, persist, and return. */
    static KeyPair loadOrCreateKey(String path) throws Exception {
        Path p = Paths.get(path);
        if (Files.exists(p)) {
            JsonNode n = new ObjectMapper().readTree(Files.readAllBytes(p));
            String skB64 = n.path("privateKeyB64").asText(null);
            String pkB64 = n.path("publicKeyB64").asText(null);
            if (skB64 == null || pkB64 == null) {
                throw new IllegalStateException("invalid key file: missing fields");
            }
            PrivateKey sk = java.security.KeyFactory.getInstance("Ed25519")
                    .generatePrivate(new PKCS8EncodedKeySpec(Base64.getDecoder().decode(skB64)));
            PublicKey pk = java.security.KeyFactory.getInstance("Ed25519")
                    .generatePublic(new X509EncodedKeySpec(Base64.getDecoder().decode(pkB64)));
            return new KeyPair(pk, sk);
        } else {
            Files.createDirectories(p.getParent());
            KeyPairGenerator g = KeyPairGenerator.getInstance("Ed25519");
            KeyPair kp = g.generateKeyPair();
            ObjectMapper M = new ObjectMapper();
            ObjectNode out = M.createObjectNode();
            out.put("privateKeyB64", Base64.getEncoder().encodeToString(kp.getPrivate().getEncoded()));
            out.put("publicKeyB64", Base64.getEncoder().encodeToString(kp.getPublic().getEncoded()));
            Files.write(p, M.writerWithDefaultPrettyPrinter().writeValueAsString(out).getBytes(StandardCharsets.UTF_8));
            return kp;
        }
    }

    static String signB64(PrivateKey sk, byte[] message) throws Exception {
        Signature s = Signature.getInstance("Ed25519");
        s.initSign(sk);
        s.update(message);
        return Base64.getEncoder().encodeToString(s.sign());
    }

    static boolean verify(PublicKey pk, byte[] message, String sigB64) throws Exception {
        Signature s = Signature.getInstance("Ed25519");
        s.initVerify(pk);
        s.update(message);
        return s.verify(Base64.getDecoder().decode(sigB64));
    }
}
