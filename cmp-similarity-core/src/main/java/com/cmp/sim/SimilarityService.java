package com.cmp.sim;

import java.util.HashMap;
import java.util.Map;

public final class SimilarityService {
    private final Map<String, OnlineStats> stats = new HashMap<>();
    private final int dim;
    private final double deltaRatioThreshold;
    private final double driftThreshold;
    public SimilarityService(int dim, double deltaRatioThreshold, double driftThreshold){
        this.dim = dim; this.deltaRatioThreshold = deltaRatioThreshold; this.driftThreshold = driftThreshold;
    }
    public synchronized void upsert(String dsId, OnlineStats delta){
        OnlineStats cur = stats.get(dsId);
        if (cur == null){ stats.put(dsId, delta); return; }
        long nBefore = cur.n; cur.merge(delta); long nAfter = cur.n;
        double ratio = (nAfter - nBefore) / (double)Math.max(1, nAfter);
        if (ratio >= deltaRatioThreshold) { /* 可触发重算事件 */ }
    }
    public OnlineStats get(String dsId){ return stats.get(dsId); }
    public double scoreCosine(String dsA, String dsB){ OnlineStats a=stats.get(dsA); OnlineStats b=stats.get(dsB); return SimilarityMetrics.cosine(a.mean, b.mean); }
    public double scoreEuclidean(String dsA, String dsB){ OnlineStats a=stats.get(dsA); OnlineStats b=stats.get(dsB); return SimilarityMetrics.euclidean(a.mean, b.mean); }
    public double scoreKlApprox(String dsA, String dsB){ OnlineStats a=stats.get(dsA); OnlineStats b=stats.get(dsB); return SimilarityMetrics.klApprox(a, b); }
    public double scoreMmdApprox(String dsA, String dsB, double gamma){ OnlineStats a=stats.get(dsA); OnlineStats b=stats.get(dsB); return SimilarityMetrics.mmdApprox(a, b, gamma); }
}