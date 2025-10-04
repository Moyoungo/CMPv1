package com.cmp.state;

import static com.cmp.state.StateEngineUtil.*;

public final class DefaultStateEngine implements StateEngine {
    @Override
    public byte[] deriveSk(String dsId, int i, byte[] st_i, byte[] st_ip1, byte[] kds) {
        checkInputs(dsId, i, st_i, st_ip1, kds);
        return com.cmp.crypto.CmpKdf.deriveSk(kds, dsId, i, st_i, st_ip1);
    }
    @Override
    public byte[] deriveNextState(String dsId, int i, byte[] st_i, byte[] sk_i, byte[] kds) {
        checkInputs(dsId, i, st_i, sk_i, kds);
        return com.cmp.crypto.CmpKdf.deriveNextState(kds, dsId, i, st_i, sk_i);
    }
}