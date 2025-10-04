package com.cmp.protocol.dto;

import com.fasterxml.jackson.annotation.JsonInclude;

import java.util.ArrayList;
import java.util.List;

/** /grant/scprf 的响应 DTO：无 iMin/iMax、无逐 DS 掩码。 */
@JsonInclude(JsonInclude.Include.NON_NULL)
public class ScprfGrantResponse {
    public String grantId;
    public long   issuedAtEpochMs;
    public long   expiresAtEpochMs;

    public ScprfAggBundle bundle;

    public List<Item> grants = new ArrayList<>();

    // 附加字段（由服务端封装后返回）：signatureB64 / cmpPublicKeyB64
    public String signatureB64;
    public String cmpPublicKeyB64;

    public static class Item {
        public String dsId;
        public int    startVersion;
        public String startStateB64; // 只在“登记起点”时非空；否则 null
    }
}
