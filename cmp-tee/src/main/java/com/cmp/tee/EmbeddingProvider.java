package com.cmp.tee;

import java.nio.charset.StandardCharsets;

final class EmbeddingProvider {
    static final int DIM = 384;
    static float[] embed(String text){
        float[] v = new float[DIM];
        byte[] b = text.getBytes(StandardCharsets.UTF_8);
        long h1 = 1469598103934665603L;
        for (byte x : b) { h1 ^= (x & 0xff); h1 *= 1099511628211L; }
        long seed = h1;
        for (int i=0;i<DIM;i++){
            seed = (seed * 1664525L + 1013904223L) & 0xffffffffffffffffL;
            long w = seed ^ (seed>>>21);
            double val = Math.sin((w & 0xffffffffL) / (double)0xffffffffL * Math.PI * 2.0);
            v[i] = (float) val;
        }
        double norm=0; for (float x:v) norm += x*x; norm = Math.sqrt(norm)+1e-9;
        for (int i=0;i<DIM;i++) v[i] /= norm;
        return v;
    }
}