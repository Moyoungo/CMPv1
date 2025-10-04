
package com.cmp.crypto.tree;
import com.cmp.crypto.HkdfSha256;
import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.Base64;
public class KeyAggTree {
  private final String treeId; private final int height; private final byte[] salt; private final byte[] kRootTag;
  private final ObjectMapper mapper = new ObjectMapper();
  public KeyAggTree(String treeId, int height, byte[] salt, byte[] kRootTag){
    if(height<=0 || height>24) throw new IllegalArgumentException("height");
    this.treeId=Objects.requireNonNull(treeId); this.height=height; this.salt=salt.clone(); this.kRootTag=kRootTag.clone();
  }
  public byte[] deriveNodeKey(int level, int index){
    byte[] info=String.format("KEY|%s|L%d|I%d", treeId, level, index).getBytes(StandardCharsets.UTF_8);
    byte[] prk=HkdfSha256.extract(salt,kRootTag); return HkdfSha256.expand(prk,info,32);
  }
  public int leafIndexOf(String dsId){ return Math.abs(dsId.hashCode()) & ((1<<height)-1); }
  public byte[] deriveLeafKey(int leafIndex){
    byte[] info=String.format("LEAF|%s|IDX%d", treeId, leafIndex).getBytes(StandardCharsets.UTF_8);
    byte[] prk=HkdfSha256.extract(salt,kRootTag); return HkdfSha256.expand(prk,info,32);
  }
  public List<Node> minimalCover(Set<Integer> leaves){
    Map<String,Node> map=new HashMap<>(); for(int leaf:leaves) map.put(height+":"+leaf,new Node(height,leaf));
    while(true){ boolean merged=false; Map<String,Node> next=new HashMap<>(); Set<String> vis=new HashSet<>();
      for(Node n:map.values()){ if(vis.contains(n.key())) continue; Node sib=sibling(n);
        if(sib!=null && map.containsKey(sib.key())){ Node p=parent(n); next.put(p.key(),p); vis.add(n.key()); vis.add(sib.key()); merged=true; }
        else { next.put(n.key(),n); vis.add(n.key()); } }
      map=next; if(!merged) break;
    }
    return new ArrayList<>(map.values());
  }
  private Node parent(Node n){ return n.level==0?null:new Node(n.level-1,n.index>>1); }
  private Node sibling(Node n){ return n.level==0?null:new Node(n.level,n.index^1); }
  public String buildBundleB64(Set<String> dsIds){
    Set<Integer> leaves=new HashSet<>(); for(String ds:dsIds) leaves.add(leafIndexOf(ds));
    List<Node> cover=minimalCover(leaves); List<AggNode> nodes=new ArrayList<>();
    for(Node n:cover){ byte[] k=deriveNodeKey(n.level,n.index);
      nodes.add(new AggNode(n.level,n.index, Base64.getUrlEncoder().withoutPadding().encodeToString(k))); }
    AggKeyBundle b=new AggKeyBundle(treeId,height, Base64.getUrlEncoder().withoutPadding().encodeToString(salt), nodes);
    try{ return Base64.getUrlEncoder().withoutPadding().encodeToString(mapper.writeValueAsBytes(b)); }catch(Exception e){ throw new RuntimeException(e); }
  }
  public byte[] deriveLeafFromBundle(String bundleB64, String dsId){
    try{ byte[] json=Base64.getUrlDecoder().decode(bundleB64);
      AggKeyBundle b=mapper.readValue(json,AggKeyBundle.class);
      int idx=leafIndexOf(dsId);
      for(AggNode an:b.nodes){ Node n=new Node(an.l,an.i); if(covers(n,idx)){
          byte[] nodeKey=Base64.getUrlDecoder().decode(an.kB64);
          byte[] prk=HkdfSha256.extract(Base64.getUrlDecoder().decode(b.saltB64), nodeKey);
          byte[] info=String.format("LEAF-DERIVE|%s|L%d|I%d|IDX%d", b.treeId, an.l, an.i, idx).getBytes(StandardCharsets.UTF_8);
          return HkdfSha256.expand(prk, info, 32);
      }}
      throw new IllegalArgumentException("not covered");
    }catch(Exception e){ throw new RuntimeException(e); }
  }
  private boolean covers(Node n,int leaf){ int span=1<<(height-n.level); int start=n.index*span; return leaf>=start && leaf<start+span; }
  public static class Node{ public final int level; public final int index; public Node(int l,int i){level=l;index=i;} public String key(){return level+":"+index;} }
  public static class AggKeyBundle{
    public final String treeId; public final int height; public final String saltB64; public final List<AggNode> nodes;
    @JsonCreator public AggKeyBundle(@JsonProperty("treeId") String treeId,@JsonProperty("height") int height,@JsonProperty("saltB64") String saltB64,@JsonProperty("nodes") List<AggNode> nodes){this.treeId=treeId;this.height=height;this.saltB64=saltB64;this.nodes=nodes;}
  }
  public static class AggNode{ public final int l; public final int i; public final String kB64;
    @JsonCreator public AggNode(@JsonProperty("l") int l,@JsonProperty("i") int i,@JsonProperty("kB64") String kB64){this.l=l;this.i=i;this.kB64=kB64;}
  }
}
