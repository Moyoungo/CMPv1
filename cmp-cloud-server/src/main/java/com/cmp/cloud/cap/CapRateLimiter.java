package com.cmp.cloud.cap;

import org.springframework.stereotype.Component;

import java.time.Instant;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;


@Component
public class CapRateLimiter {
    private static class Win { long sec; int cnt; }
    private final Map<String, Win> map = new ConcurrentHashMap<>();

    public boolean allow(String clientId, Integer qpsLimit){
        if (qpsLimit == null || qpsLimit <= 0) return true;
        long nowSec = Instant.now().getEpochSecond();
        Win w = map.computeIfAbsent(clientId, k -> new Win());
        synchronized (w){
            if (w.sec != nowSec){ w.sec = nowSec; w.cnt = 0; }
            if (w.cnt + 1 > qpsLimit) return false;
            w.cnt++; return true;
        }
    }
}
