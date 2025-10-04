package com.cmp.cloud.service;

import com.cmp.index.FileIndexStore;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;

@Service
public class IndexIngestService {

    private final FileIndexStore store;
    private final SeqAllocator allocator;


    public IndexIngestService(FileIndexStore store,
                              @Value("${cmp.index.root:./data/index}") String indexRoot) throws Exception {
        this.store = store;
        this.allocator = new SeqAllocator(Paths.get(indexRoot));
    }

    // 保持原有 index.seq.server.assign 语义（默认由服务器分配）
    @Value("${index.seq.server.assign:true}")
    private boolean serverAssignSeq;

    public void upload(String dsId, ArrayNode postings) throws Exception {
        List<JsonNode> list = new ArrayList<>(postings.size());
        for (JsonNode p : postings) {
            String trapdoorB64 = p.path("trapdoorB64").asText(null);
            String payloadB64  = p.path("payloadB64").asText(null);
            int vStart = p.path("vStart").asInt(Integer.MIN_VALUE);
            int vEnd   = p.path("vEnd").asInt(Integer.MAX_VALUE);
            long seq   = p.path("seq").asLong(-1L);
            if (trapdoorB64 == null || payloadB64 == null) continue;

            if (serverAssignSeq || seq <= 0L) {
                seq = allocator.next(dsId, trapdoorB64);
            }

            ObjectNode out = JsonNodeFactory.instance.objectNode();
            out.put("trapdoorB64", trapdoorB64);
            out.put("payloadB64", payloadB64);
            out.put("seq", seq);
            out.put("vStart", vStart);
            out.put("vEnd", vEnd);
            list.add(out);
        }
        if (!list.isEmpty()) {
            store.appendPostings(dsId, list);
        }
    }
}
