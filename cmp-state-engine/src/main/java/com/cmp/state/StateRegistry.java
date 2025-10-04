package com.cmp.state;
import com.cmp.shared.model.*; import java.io.IOException; import java.nio.file.Path; import java.util.Optional;
public interface StateRegistry {
  void append(DsId ds, State st, StateKey sk) throws IOException;
  State latest(DsId ds) throws IOException;
  Optional<PresentKey> skOf(DsId ds, int version) throws IOException;
  static StateRegistry file(Path root){ return new FileStateRegistry(root); }
}