package com.cmp.sim;

public final class SimilarityMetrics {
    public static double cosine(double[] meanA, double[] meanB){
        double dot=0, na=0, nb=0;
        for (int i=0;i<meanA.length;i++){
            dot += meanA[i]*meanB[i]; na += meanA[i]*meanA[i]; nb += meanB[i]*meanB[i];
        }
        double denom = Math.sqrt(na)*Math.sqrt(nb) + 1e-12;
        return dot / denom;
    }
    public static double euclidean(double[] meanA, double[] meanB){
        double s=0; for (int i=0;i<meanA.length;i++){ double d = meanA[i] - meanB[i]; s += d*d; } return Math.sqrt(s);
    }
    public static double klApprox(OnlineStats a, OnlineStats b){
        double[] mu1 = a.mean, mu2 = b.mean;
        double var2 = Math.max(1e-9, b.dot / Math.max(1, b.n) - l2(mu2));
        double dist2 = 0; for (int i=0;i<mu1.length;i++){ double d = mu1[i]-mu2[i]; dist2 += d*d; }
        return 0.5 * dist2 / var2;
    }
    public static double mmdApprox(OnlineStats a, OnlineStats b, double gamma){
        double k11 = rbf(a.mean, a.mean, gamma);
        double k22 = rbf(b.mean, b.mean, gamma);
        double k12 = rbf(a.mean, b.mean, gamma);
        return k11 + k22 - 2*k12;
    }
    private static double rbf(double[] x, double[] y, double gamma){
        double s=0; for (int i=0;i<x.length;i++){ double d=x[i]-y[i]; s+=d*d; } return Math.exp(-gamma * s);
    }
    private static double l2(double[] x){ double s=0; for(double v:x) s+=v*v; return s; }
}