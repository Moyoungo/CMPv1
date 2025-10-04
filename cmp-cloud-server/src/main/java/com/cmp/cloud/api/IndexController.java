package com.cmp.cloud.api;

import com.cmp.cloud.service.IndexIngestService;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/v1/index")
public class IndexController {

    private static final ObjectMapper M = new ObjectMapper();
    private final IndexIngestService ingestService;

    public IndexController(IndexIngestService ingestService) {
        this.ingestService = ingestService;
    }


    @PostMapping("/upload")
    public ResponseEntity<?> upload(@RequestBody JsonNode body) {
        try {
            String dsId = body.path("dsId").asText(null);
            JsonNode postingsNode = body.path("postings");
            if (dsId == null || postingsNode == null || !postingsNode.isArray()) {
                ObjectNode err = M.createObjectNode().put("ok", false).put("reason", "bad params: need dsId and postings[]");
                return ResponseEntity.badRequest().body(err);
            }
            ArrayNode postings = (ArrayNode) postingsNode;
            ingestService.upload(dsId, postings);
            ObjectNode out = M.createObjectNode().put("ok", true).put("count", postings.size());
            return ResponseEntity.ok(out);
        } catch (Exception e) {
            ObjectNode err = M.createObjectNode().put("ok", false).put("reason", "ingest failed: " + e.getMessage());
            return ResponseEntity.status(500).body(err);
        }
    }
}
