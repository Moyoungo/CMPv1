
package com.cmp.cloud.model;
import javax.validation.constraints.Min;
import javax.validation.constraints.NotBlank;
import javax.validation.constraints.NotNull;
import java.util.List;
public class IndexUploadRequest {
  @NotBlank public String dsId;
  @NotNull public List<Posting> postings;
  public List<Tombstone> tombstones;
  public static class Posting { 
    public String docId; public String payloadB64; public Long seq; 
    @NotBlank public String trapdoorB64; @Min(0) public int vStart; @Min(0) public int vEnd; }
  public static class Tombstone { @NotBlank public String docId; @Min(0) public int version; }
}
