package com.cmp.client;

import com.cmp.protocol.dto.ScprfAggBundle;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.*;

/**
 * KeyDeriverScprf
 *
 * 客户端从 SC-PRF 聚合材料（覆盖节点）派生每个数据源的 k_ds。
 * 用法：
 *   KeyDeriverScprf kd = new KeyDeriverScprf(bundle);
 *   byte[] kds = kd.deriveKds("DS1");
 *
 * 注意：若 deriveKds 返回 null，表示该 dsId 不在覆盖集合（未被授权）。
 */
public class KeyDeriverScprf {

    private final String namespace;
    private final int depth;
    private final Map<String, byte[]> nodeKeyByPath; // path -> key

    public KeyDeriverScprf(ScprfAggBundle bundle) {
        this.namespace = Objects.requireNonNull(bundle.namespace, "bundle.namespace");
        this.depth = bundle.treeDepth;
        this.nodeKeyByPath = new HashMap<>();
        for (ScprfAggBundle.Node n : bundle.nodes) {
            nodeKeyByPath.put(n.path, Base64.getDecoder().decode(n.keyB64));
        }
    }

    /** 为给定 dsId 派生 k_ds；未授权则返回 null。 */
    public byte[] deriveKds(String dsId) {
        // 1) 算该 dsId 的叶路径（长 depth 的 0/1 字符串）
        byte[] h = sha256((namespace + "|" + dsId).getBytes(StandardCharsets.UTF_8));
        int v = ((h[0] & 0xff) << 8) | (h[1] & 0xff);
        int mask = (1 << depth) - 1;
        int idx = v & mask;
        String leafPath = String.format("%" + depth + "s", Integer.toBinaryString(idx)).replace(' ', '0');

        // 2) 找覆盖节点中“最长前缀”匹配 leafPath 的那个节点
        String best = null;
        for (String p : nodeKeyByPath.keySet()) {
            if (leafPath.startsWith(p)) {
                if (best == null || p.length() > best.length()) best = p;
            }
        }
        if (best == null) return null; // 未被覆盖 = 未授权

        // 3) 从该节点密钥沿剩余路径推导子节点，得到 K_leaf
        byte[] k = nodeKeyByPath.get(best);
        for (int i = best.length(); i < depth; i++) {
            char bit = leafPath.charAt(i);
            k = hmac(k, new byte[]{ (byte)(bit=='0'?'L':'R') });
        }

        // 4) 最终 k_ds = HMAC(K_leaf, "LEAF|" + SHA256(namespace||dsId))  （域分离，避免两层 PRF碰撞）
        byte[] label = ("LEAF|" + b64(sha256((namespace + "|" + dsId).getBytes(StandardCharsets.UTF_8)))).getBytes(StandardCharsets.UTF_8);
        return hmac(k, label);
    }

    // -------------------- utils --------------------
    private static byte[] hmac(byte[] key, byte[] msg) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            return mac.doFinal(msg);
        } catch (GeneralSecurityException e) {
            throw new RuntimeException(e);
        }
    }
    private static byte[] sha256(byte[] input) {
        try {
            java.security.MessageDigest md = java.security.MessageDigest.getInstance("SHA-256");
            return md.digest(input);
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }
    private static String b64(byte[] v) { return Base64.getEncoder().encodeToString(v); }
}
