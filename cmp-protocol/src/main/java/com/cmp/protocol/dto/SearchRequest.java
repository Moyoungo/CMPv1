package com.cmp.protocol.dto;

public class SearchRequest {
    public String dsId;
    public int version;
    public SearchRequest(){}
    public SearchRequest(String dsId, int version){ this.dsId=dsId; this.version=version; }
}