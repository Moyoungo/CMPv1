package com.cmp.cloud.api;

import com.cmp.state.ReliableStateRegistry;
import org.springframework.stereotype.Service;


@Service
public class StateFrontierService {
    private final ReliableStateRegistry registry;
    public StateFrontierService(ReliableStateRegistry registry) { this.registry = registry; }


    public int frontier(String dsId) { return registry.frontier(dsId); }


    public int frontierInclusive(String dsId) { return registry.frontierInclusive(dsId); }
}
