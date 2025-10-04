package com.cmp.cloud.api;

import com.cmp.cloud.dto.BucketUploadRequest;
import com.cmp.cloud.dto.SearchBucketRequest;
import com.cmp.cloud.dto.SearchBucketResponse;
import com.cmp.cloud.service.BucketIndexIngestService;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/v1/bucket")
public class BucketIndexController {

    private final BucketIndexIngestService svc;

    public BucketIndexController(BucketIndexIngestService svc) {
        this.svc = svc;
    }


    @PostMapping("/index/upload")
    public ResponseEntity<?> upload(@RequestBody BucketUploadRequest req) {
        svc.ingest(req);
        return ResponseEntity.ok().build();
    }


    @PostMapping("/search")
    public ResponseEntity<SearchBucketResponse> search(@RequestBody SearchBucketRequest req) {
        return ResponseEntity.ok(svc.search(req));
    }
}
