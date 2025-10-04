package com.cmp.crypto;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.Objects;

/**
 * 兼容层：保留旧 Kdf 的方法签名，但全部委托到统一的 CmpKdf / CmpDocumentCrypto。
 * 目的：不改业务调用点，彻底消除“自拼标签”的多实现混用。
 */
public final class Kdf {

    private Kdf(){}

    /** 旧：K_w = HMAC(K_ds, "KW|"|w)  -> 新：CmpKdf.deriveKeywordKey */
    public static byte[] kw(byte[] kds, String w){
        return CmpKdf.deriveKeywordKey(requireLen(kds), nonEmpty(w));
    }

    /** 旧：TD_{w,i} = HMAC(K_w,"TD|"|ST_i) -> 新：CmpKdf.deriveTrapdoor */
    public static byte[] trapdoor(byte[] kds, String w, byte[] st_i){
        return CmpKdf.deriveTrapdoor(kw(kds, w), require(st_i));
    }

    /** 新增：CT_{w,i}（有些地方会用到） */
    public static byte[] ct(byte[] kds, String w, byte[] st_i){
        return CmpKdf.deriveCt(kw(kds, w), require(st_i));
    }

    /**
     * 旧：kDoc(kds, dsId, docId, st_i) —— 旧实现把 dsId/st_i 也揉进来了。
     * 新：文档密钥统一用 CmpDocumentCrypto.deriveDocKey(kds, docId)，忽略 dsId/st_i。
     * 如需强隔离，请在外层把 dsId 合并到 docId 命名空间（例如 dsId + ":" + docId）。
     */
    public static byte[] kDoc(byte[] kds, String dsId, String docId, byte[] st_i){
        // 兼容：不再使用 dsId / st_i；统一派生方式，避免多实现。
        return CmpDocumentCrypto.deriveDocKey(requireLen(kds), nonEmpty(docId));
    }

    // --------- 以下方法仅为兼容旧代码中的静态工具引用（尽量不要再使用） ---------

    public static byte[] tag(String s){ return s == null ? new byte[0] : s.getBytes(StandardCharsets.UTF_8); }

    public static byte[] concat(byte[]... ps){
        int n = 0; for (byte[] p : ps) n += (p == null ? 0 : p.length);
        ByteBuffer buf = ByteBuffer.allocate(n).order(ByteOrder.BIG_ENDIAN);
        for (byte[] p : ps) if (p != null) buf.put(p);
        return buf.array();
    }

    private static byte[] require(byte[] b){ return Objects.requireNonNull(b, "bytes"); }
    private static byte[] requireLen(byte[] k){ if (k == null || k.length == 0) throw new IllegalArgumentException("key empty"); return k; }
    private static String nonEmpty(String s){ if (s == null || s.isBlank()) throw new IllegalArgumentException("blank"); return s; }
}
