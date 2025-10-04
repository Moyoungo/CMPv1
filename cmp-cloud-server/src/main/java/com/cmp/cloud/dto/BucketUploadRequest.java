package com.cmp.cloud.dto;

import java.util.List;


public class BucketUploadRequest {
    public String dsId;
    public String utB64;
    public List<BucketEntryDTO> entries;
}
