package com.cmp.cloud.cap;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

@Component
public class CapConfig {
    @Value("${cmp.cap.enforce:false}") public boolean enforce;
    @Value("${cmp.cap.secret:dev-secret}") public String secret;
    @Value("${cmp.audit.dir:./data/audit}") public String auditDir;
}
