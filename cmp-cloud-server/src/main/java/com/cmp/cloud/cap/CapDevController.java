package com.cmp.cloud.cap;

import org.springframework.http.ResponseEntity;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.*;

import javax.servlet.http.HttpServletRequest;
import javax.validation.Valid;
import javax.validation.constraints.NotBlank;
import javax.validation.constraints.NotNull;








@RestController
@RequestMapping("/api/v1/cap")
@Validated
public class CapDevController {

    private final CapGuard guard;
    public CapDevController(CapGuard guard){ this.guard = guard; }

    public static final class IssueReq {
        @NotBlank public String clientId;
        @NotBlank public String dsId;         // 单数据源
        @NotNull  public Long   starts;       // nbf：秒
        @NotNull  public Long   expSeconds;
        @NotNull  public Integer qps;
    }
    public static final class IssueResp { public final String capB64; public IssueResp(String cap){ this.capB64 = cap; } }

    @PostMapping("/dev-issue")
    public ResponseEntity<?> devIssue(@Valid @RequestBody IssueReq req, HttpServletRequest http) {
        try {
            String cap = guard.devIssue(req.clientId, req.dsId, req.starts, req.expSeconds, req.qps);
            return ResponseEntity.ok(new IssueResp(cap));
        } catch (Exception e) {
            return ResponseEntity.status(500).body("issue failed: " + e.getMessage());
        }
    }
}
