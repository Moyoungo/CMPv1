package com.cmp.cloud.cap;

import java.util.List;
import java.util.Map;

public class CapModels {

    public static class CapPayload {
        public String clientId;
        public List<String> ds;
        public Map<String, List<Integer>> starts;
        public long exp;
        public String nonce;
        public Integer qps;
    }

    public static class CapContext {
        public final CapPayload payload;
        public CapContext(CapPayload p){ this.payload = p; }
        public String clientId(){ return payload.clientId; }
    }
}
