package com.cmp.agent;

import java.io.IOException;
import java.nio.file.Path;

public final class SegmentManager {
    private final CmpRegWriter cmpReg;
    private final CloudStatesWriter cloud;
    public SegmentManager(Path cmpRoot, Path cloudRoot, String dsId){
        this.cmpReg = new CmpRegWriter(cmpRoot, dsId);
        this.cloud = new CloudStatesWriter(cloudRoot, dsId);
    }
    public void completeSegment(String dsId, int vBreak, int vNextStart, String nextStartStateB64) throws IOException {
        cloud.putBreak(vBreak);
        cmpReg.addBreak(dsId, vBreak);
        cmpReg.addStart(dsId, vNextStart, nextStartStateB64);
        cloud.putPresent(vNextStart, nextStartStateB64, null);
    }
}