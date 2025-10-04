package com.cmp.cloud.api;

import com.cmp.state.ReliableStateRegistry;
import com.cmp.state.ReliableStateRegistry.AdvanceResult;
import org.springframework.http.ResponseEntity;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.*;

import javax.validation.Valid;
import javax.validation.constraints.NotBlank;
import javax.validation.constraints.NotNull;






@RestController
@RequestMapping("/api/v1/state")
@Validated
public class StateAdminController {

    private final ReliableStateRegistry registry;

    public StateAdminController(ReliableStateRegistry registry) {
        this.registry = registry;
    }

    @PostMapping("/advance")
    public ResponseEntity<AdvanceResp> advance(@Valid @RequestBody AdvanceReq req) {
        AdvanceResult r = registry.advance(req.dsId, req.vNext, req.stNextB64, req.skPrevB64);
        return ResponseEntity.ok(new AdvanceResp(r.frontier, r.frontierInclusive));
    }

    // ---- DTO ----
    public static class AdvanceReq {
        @NotBlank public String dsId;
        @NotNull  public Integer vNext;
        public String  stNextB64;
        public String  skPrevB64;
    }
    public static class AdvanceResp {
        public final int frontier;
        public final int frontierInclusive;
        public AdvanceResp(int b, int vincl){ this.frontier = b; this.frontierInclusive = vincl; }
    }
}
