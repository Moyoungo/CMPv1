package com.cmp.index;

import java.io.Closeable;
import java.util.List;
import java.util.Map;

/**
 * UT -> (label -> maskedDoc) 的两层索引。
 * UT、label、maskedDoc 一律使用 Base64 文本在 API 中传递，落盘时使用 NDJSON。
 */
public interface BucketIndexStore extends Closeable {

    /** 追加一批同一 UT 的条目（同一关键字、同一状态批次）。 */
    void appendBatch(String dsId, String utB64, List<Entry> entries);

    /** 扫描一个 UT 桶，返回按 t=0..n-1 顺序的条目列表。 */
    List<Entry> scanBucket(String dsId, String utB64);

    /** 可选统计信息（文件数、条目数等），便于运维。 */
    Map<String, Object> stats();

    /** 简单 (l, d) 元组 */
    final class Entry {
        public final String lB64;
        public final String dB64;
        public Entry(String lB64, String dB64) {
            this.lB64 = lB64;
            this.dB64 = dB64;
        }
    }
}
