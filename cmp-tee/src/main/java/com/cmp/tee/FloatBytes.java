package com.cmp.tee;

import java.nio.ByteBuffer;

final class FloatBytes {
    static byte[] toBytes(float[] v){
        ByteBuffer b = ByteBuffer.allocate(v.length * 4).order(java.nio.ByteOrder.LITTLE_ENDIAN);
        for (float x : v) b.putFloat(x);
        return b.array();
    }
}