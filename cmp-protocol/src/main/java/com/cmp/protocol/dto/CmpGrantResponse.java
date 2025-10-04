package com.cmp.protocol.dto;

import java.util.ArrayList;
import java.util.List;

public class CmpGrantResponse {
    public String grantId;
    public long issuedAtEpochMs;
    public long expiresAtEpochMs;
    public String aggKeyB64;
    public String signatureB64;
    public String cmpPublicKeyB64;
    public List<String> capB64List = new ArrayList<>();
    public List<Item> grants = new ArrayList<>();
    public static class Item {
        public String dsId;
        public int startVersion;
        public String startStateB64;
        public String maskedKdsB64;
        public Integer kdsVersion;
    }
}