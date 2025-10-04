package com.cmp.cloud.service;

import java.util.Optional;


public interface StateAccess {
    Optional<byte[]> getSkForState(String dsId, byte[] stI);
}
