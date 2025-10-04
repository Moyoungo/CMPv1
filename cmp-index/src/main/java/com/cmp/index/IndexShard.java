package com.cmp.index;
import java.util.*;
public record IndexShard(long stateVersion, List<TagPosting> postings, List<EncryptedDocument> documents) {
  public IndexShard {
    postings  = Collections.unmodifiableList(new ArrayList<>(postings));
    documents = Collections.unmodifiableList(new ArrayList<>(documents));
  }
}