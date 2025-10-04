package com.cmp.service;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;

import java.util.UUID;

/** 能力令牌（CMP 侧生成，云端验签） */
final class CapToken {
    final String clientId;
    final String dsId;
    final int iMin;
    final int iMax;
    final String grantId;
    final long issuedAt;
    final long expiresAt;
    final String nonce;

    CapToken(String clientId, String dsId, int iMin, int iMax, String grantId, long issuedAt, long expiresAt) {
        this.clientId = clientId;
        this.dsId = dsId;
        this.iMin = iMin;
        this.iMax = iMax;
        this.grantId = grantId;
        this.issuedAt = issuedAt;
        this.expiresAt = expiresAt;
        this.nonce = UUID.randomUUID().toString();
    }

    ObjectNode toJson(ObjectMapper m) {
        ObjectNode n = m.createObjectNode();
        n.put("typ", "CMP-CAP/v1");
        n.put("clientId", clientId);
        n.put("dsId", dsId);
        n.put("iMin", iMin);
        n.put("iMax", iMax);
        n.put("grantId", grantId);
        n.put("issuedAt", issuedAt);
        n.put("expiresAt", expiresAt);
        n.put("nonce", nonce);
        return n;
    }
}