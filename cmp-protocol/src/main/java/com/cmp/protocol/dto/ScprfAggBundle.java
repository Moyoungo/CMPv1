package com.cmp.protocol.dto;

import com.fasterxml.jackson.annotation.JsonInclude;

import java.util.List;

/** SC-PRF 聚合材料（只包含覆盖节点；绝不包含根密钥）。 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public class ScprfAggBundle {
    public String epochId;     // 例如 "20250928"
    public int    treeDepth;   // 例如 16
    public String namespace;   // 例如 "cmp.default"
    public List<Node> nodes;   // 覆盖节点（path 为 '0'/'1' 路径；keyB64 为该节点密钥）

    public static class Node {
        public String path;    // 不含 root（root = "" 不会下发）
        public String keyB64;  // HMAC 派生出的节点密钥
        public Node() {}
        public Node(String path, String keyB64) { this.path = path; this.keyB64 = keyB64; }
    }
}
