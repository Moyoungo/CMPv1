package com.cmp.state;
import com.cmp.shared.model.*; import com.fasterxml.jackson.core.type.TypeReference; import com.fasterxml.jackson.databind.ObjectMapper; import com.fasterxml.jackson.databind.SerializationFeature;
import java.io.*; import java.nio.file.*; import java.util.*; import java.util.Base64;
class FileStateRegistry implements StateRegistry{
  private final Path root; private static final ObjectMapper M=new ObjectMapper().enable(SerializationFeature.INDENT_OUTPUT);
  FileStateRegistry(Path r){this.root=r;}
  private Path fileOf(DsId ds){ return root.resolve(ds.value()).resolve("states.json"); }
  public synchronized void append(DsId ds, State st, StateKey sk) throws IOException{
    List<Map<String,Object>> list = readAll(ds);
    Map<String,Object> row=new LinkedHashMap<>(); row.put("version", st.version()); row.put("stateB64", Base64.getEncoder().encodeToString(st.value()));
    row.put("skB64", (sk instanceof PresentKey pk)? Base64.getEncoder().encodeToString(pk.value()): null);
    list.add(row); writeAll(ds,list);
  }
  public synchronized State latest(DsId ds) throws IOException{
    List<Map<String,Object>> list=readAll(ds); if(list.isEmpty()) throw new IOException("no state"); Map<String,Object> last=list.get(list.size()-1);
    byte[] v=Base64.getDecoder().decode((String)last.get("stateB64")); int ver=((Number)last.get("version")).intValue(); return new State(v,ver);
  }
  public synchronized java.util.Optional<PresentKey> skOf(DsId ds, int version) throws IOException{
    for(Map<String,Object> row: readAll(ds)){ if(((Number)row.get("version")).intValue()==version){ String sk=(String)row.get("skB64"); if(sk==null||sk.isBlank()) return java.util.Optional.empty(); return java.util.Optional.of(new PresentKey(Base64.getDecoder().decode(sk))); } } return java.util.Optional.empty();
  }
  private List<Map<String,Object>> readAll(DsId ds) throws IOException{ Path p=fileOf(ds); if(!Files.exists(p)) return new ArrayList<>(); String json=Files.readString(p); return new ArrayList<>(M.readValue(json, new TypeReference<List<Map<String,Object>>>(){})); }
  private void writeAll(DsId ds, List<Map<String,Object>> list) throws IOException{ Path p=fileOf(ds); Files.createDirectories(p.getParent()); Files.writeString(p, M.writerWithDefaultPrettyPrinter().writeValueAsString(list)); }
}