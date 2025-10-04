package com.cmp.state;

public interface StateEngine {
    byte[] deriveSk(String dsId, int i, byte[] st_i, byte[] st_ip1, byte[] kds);
    byte[] deriveNextState(String dsId, int i, byte[] st_i, byte[] sk_i, byte[] kds);
    default boolean verifyTransition(String dsId, int i, byte[] st_i, byte[] st_ip1, byte[] kds){
        byte[] sk = deriveSk(dsId, i, st_i, st_ip1, kds);
        byte[] recomputed = deriveNextState(dsId, i, st_i, sk, kds);
        return java.util.Arrays.equals(recomputed, st_ip1);
    }
}