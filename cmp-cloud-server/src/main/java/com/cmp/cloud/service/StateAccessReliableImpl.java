package com.cmp.cloud.service;

import java.io.FileInputStream;
import java.io.IOException;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;
import java.util.Objects;
import java.util.Optional;
import java.util.Properties;













public class StateAccessReliableImpl {


    private final Object registry;


    private final Path fallbackRoot;

    public StateAccessReliableImpl(Object registry) {
        this.registry = registry;
        String root = System.getProperty("state.registry.root", "data/state-registry");
        this.fallbackRoot = Path.of(root);
    }


    public StateAccessReliableImpl() {
        this(null);
    }





    public Optional<byte[]> getSkForState(String dsId, byte[] stI) {
        Objects.requireNonNull(dsId, "dsId");
        Objects.requireNonNull(stI,  "stI");

        String stB64 = Base64.getEncoder().encodeToString(stI);


        String skB64 = tryFromRegistry(dsId, stB64);
        if (skB64 == null) {

            skB64 = tryFromFile(dsId, stB64);
        }

        if (skB64 == null || skB64.isEmpty()) return Optional.empty();
        try {
            byte[] sk = Base64.getDecoder().decode(skB64);
            return Optional.of(sk);
        } catch (IllegalArgumentException bad) {
            // 数据被写坏时，安全起见视为不存在
            return Optional.empty();
        }
    }











    private String tryFromRegistry(String dsId, String stB64) {
        if (registry == null) return null;

        String[] candidates = new String[]{
                "getSkByStBase64",
                "getSkByStateBase64",
                "getSkByState",
                "getSk",
                "loadSk"
        };
        for (String name : candidates) {
            String v = invoke2String(registry, name, dsId, stB64);
            if (v != null) return v;
        }
        return null;
    }

    private static String invoke2String(Object target, String method, String dsId, String stB64) {
        try {
            Method m = target.getClass().getMethod(method, String.class, String.class);
            Object ret = m.invoke(target, dsId, stB64);
            if (ret == null) return null;
            if (ret instanceof String) return (String) ret;
            // 兼容 Optional<String>
            if (ret instanceof Optional) {
                Optional<?> opt = (Optional<?>) ret;
                Object o = opt.orElse(null);
                return (o instanceof String) ? (String) o : null;
            }
            return String.valueOf(ret);
        } catch (NoSuchMethodException e) {
            return null;
        } catch (Exception e) {


            return null;
        }
    }

    /* ================== 兜底文件读取 ================== */

    private String tryFromFile(String dsId, String stB64) {
        try {
            Path dir = fallbackRoot;
            if (!Files.exists(dir)) return null;

            Path file = dir.resolve(safe(dsId) + ".properties");
            if (!Files.isReadable(file)) return null;

            Properties p = new Properties();
            try (FileInputStream in = new FileInputStream(file.toFile())) {
                p.load(in);
            }
            String key = "sk." + stB64;
            String v = p.getProperty(key);
            if (v == null) return null;
            v = v.trim();
            return v.isEmpty() ? null : v;
        } catch (IOException e) {
            return null;
        }
    }



    private static String safe(String s) {
        StringBuilder sb = new StringBuilder(s.length());
        for (char c : s.toCharArray()) {
            if (Character.isLetterOrDigit(c) || c == '-' || c == '_') sb.append(c);
            else sb.append('_');
        }
        return sb.toString();
    }
}
