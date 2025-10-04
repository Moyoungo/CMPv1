package com.cmp.cloud.api;

import com.cmp.cloud.cap.CapGuard;
import com.cmp.state.ReliableStateRegistry;
import com.cmp.state.ReliableStateRegistry.StateRow;
import org.springframework.http.ResponseEntity;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.*;

import javax.servlet.http.HttpServletRequest;
import javax.validation.Valid;
import javax.validation.constraints.NotBlank;
import javax.validation.constraints.NotNull;
import java.util.Optional;

@RestController
@RequestMapping("/api/v1/state")
@Validated
public class SkDistributionController {

    private final ReliableStateRegistry registry;
    private final StateFrontierService frontier;
    private final CapGuard capGuard;

    public SkDistributionController(ReliableStateRegistry registry,
                                    StateFrontierService frontier,
                                    CapGuard capGuard) {
        this.registry = registry;
        this.frontier = frontier;
        this.capGuard = capGuard;
    }

    @PostMapping("/get-sk")
    public ResponseEntity<?> getSk(@Valid @RequestBody SkReq req, HttpServletRequest http) {
        try {
            int b = frontier.frontier(req.dsId);

            capGuard.guardGetSk(http, req.dsId, req.version, b);

            Optional<StateRow> rowOpt = registry.get(req.dsId, req.version);
            if (rowOpt.isPresent()) return ResponseEntity.ok(new SkResp(rowOpt.get().skB64));
            return ResponseEntity.status(404).body(new ErrorResp("state not found", b));
        } catch (CapGuard.CapException ce) {
            return ResponseEntity.status(ce.status).body(new ErrorResp(ce.getMessage(), frontier.frontier(req.dsId)));
        } catch (Exception e) {
            return ResponseEntity.status(500).body(new ErrorResp("get-sk failed", frontier.frontier(req.dsId)));
        }
    }

    // -------- DTO --------
    public static class SkReq { @NotBlank public String dsId; @NotNull public Integer version; }
    public static class SkResp { public final String skB64; public SkResp(String s){ this.skB64=s; } }
    public static class ErrorResp { public final String error; public final int frontier; public ErrorResp(String e,int f){ this.error=e; this.frontier=f; } }
}
