package com.cmp.protocol.dto;

public class SearchResponse {
    public String dsId;
    public int version;
    public String skB64;
    public SearchResponse(){}
    public SearchResponse(String dsId, int version, String skB64){ this.dsId=dsId; this.version=version; this.skB64=skB64; }
}