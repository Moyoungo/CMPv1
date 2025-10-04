package com.cmp.cloud.dto;

import java.util.ArrayList;
import java.util.List;

public class SearchBucketResponse {
    public String dsId;
    public int batchesTouched;
    public List<String> docIds = new ArrayList<>();
}
