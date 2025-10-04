package com.cmp.cli;

import com.cmp.client.ClientStateDriver;

public class Main {
    public static void main(String[] args) throws Exception {
        // 带默认值，没配 VM 选项也能跑
        String cmpUrl   = System.getProperty("cmp.url",   "http://localhost:6060");
        String cloudUrl = System.getProperty("cloud.url", "http://localhost:7070");
        String clientId = System.getProperty("client.id", "C1");
        String dsId     = System.getProperty("ds.id",     "ds-001");
        int startVer    = Integer.parseInt(System.getProperty("start.version", "0"));

        System.out.printf(
                "RESOLVED -> cmp.url=%s  cloud.url=%s  client.id=%s  ds.id=%s  start.version=%d%n",
                cmpUrl, cloudUrl, clientId, dsId, startVer
        );

        ClientStateDriver driver = new ClientStateDriver(cmpUrl, cloudUrl);
        ClientStateDriver.Result r = driver.run(clientId, dsId, startVer);

        System.out.println("DONE. states=" + r.states.size()
                + "  sks=" + r.sks.size()
                + "  lastVersion=" + r.lastVersion
                + "  hitBreak=" + r.hitBreak);
    }
}
