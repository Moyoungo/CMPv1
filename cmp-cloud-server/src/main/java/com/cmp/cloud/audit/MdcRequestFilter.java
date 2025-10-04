package com.cmp.cloud.audit;

import org.slf4j.MDC;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;

import javax.servlet.*;
import javax.servlet.http.HttpServletRequest;
import java.io.IOException;
import java.util.UUID;

@Component
@Order(Ordered.HIGHEST_PRECEDENCE)
public class MdcRequestFilter implements Filter {

    @Override
    public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain)
            throws IOException, ServletException {
        String reqId = UUID.randomUUID().toString();
        MDC.put("reqId", reqId);
        try {
            chain.doFilter(request, response);
        } finally {
            MDC.remove("reqId");
        }
    }
}
