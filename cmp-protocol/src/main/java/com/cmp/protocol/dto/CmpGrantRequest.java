package com.cmp.protocol.dto;

import java.util.List;

public class CmpGrantRequest {
    public String clientId;
    public List<Item> requests;
    public static class Item {
        public String dsId;
        public int startVersion;
    }
}