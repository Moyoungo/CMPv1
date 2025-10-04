
package com.cmp.index;
import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonProperty;
public class KeywordPosting {
  public final String dsId; public final String trapdoorB64; public final String docId; public final int vStart; public final int vEnd;
  @JsonCreator public KeywordPosting(@JsonProperty("dsId") String dsId,@JsonProperty("trapdoorB64") String trapdoorB64,@JsonProperty("docId") String docId,@JsonProperty("vStart") int vStart,@JsonProperty("vEnd") int vEnd){
    this.dsId=dsId; this.trapdoorB64=trapdoorB64; this.docId=docId; this.vStart=vStart; this.vEnd=vEnd;
  }
}
