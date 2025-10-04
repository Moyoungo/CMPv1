package com.cmp.cloud.api;

import com.cmp.index.TombstoneStore;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/v1/tombstone")
public class TombstoneController {

    private final TombstoneStore store;

    public TombstoneController(TombstoneStore store){
        this.store = store;
    }

    @PostMapping("/add")
    public ResponseEntity<JsonNode> add(@RequestBody JsonNode req) throws Exception {
        String dsId = req.path("dsId").asText(null);
        String docId = req.path("docId").asText(null);
        int version = req.path("version").asInt(-1);
        ObjectNode out = JsonNodeFactory.instance.objectNode();
        if (dsId==null || docId==null || version<0){
            out.put("ok", false).put("reason","bad params");
            return ResponseEntity.ok(out);
        }
        store.add(dsId, docId, version);
        out.put("ok", true);
        return ResponseEntity.ok(out);
    }
}
