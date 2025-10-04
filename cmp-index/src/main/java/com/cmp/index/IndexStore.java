package com.cmp.index;

import java.io.IOException;
import java.util.List;

public interface IndexStore {
    void add(KeywordPosting posting) throws IOException;
    void tombstone(String dsId, String docId, int vDel) throws IOException;
    List<String> searchDocIds(String dsId, String trapdoorB64, int versionMax) throws IOException;
}