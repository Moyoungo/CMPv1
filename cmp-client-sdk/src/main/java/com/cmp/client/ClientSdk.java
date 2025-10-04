package com.cmp.client;

import com.cmp.protocol.dto.SearchRequest;
import com.cmp.protocol.dto.SearchResponse;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;

import java.nio.charset.StandardCharsets;
import java.util.Optional;

public class ClientSdk {
    private static final ObjectMapper M = new ObjectMapper();
    private final String cloudBase;

    public ClientSdk(String cloudBase){ this.cloudBase = cloudBase; }

    public Optional<String> requestSk(String dsId, int version){
        try {
            String url = cloudBase + "/search/byTag";
            SearchRequest req = new SearchRequest(dsId, version);
            String body = M.writeValueAsString(req);
            // post and parse
            ObjectNode resp = (ObjectNode) HttpJson.postJson(url, body);
            SearchResponse r = M.treeToValue(resp, SearchResponse.class);
            return Optional.ofNullable(r.skB64);
        } catch (Exception e){
            throw new RuntimeException(e);
        }
    }
}
