package com.cmp.cloud.service;

import com.cmp.cloud.dto.BucketEntryDTO;
import com.cmp.cloud.dto.BucketUploadRequest;
import com.cmp.cloud.dto.SearchBucketRequest;
import com.cmp.cloud.dto.SearchBucketResponse;
import com.cmp.index.BucketIndexStore;
import com.cmp.index.BucketKeyDerivation;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.*;
import java.util.stream.Collectors;

@Service
public class BucketIndexIngestService {

    private final BucketIndexStore store;
    private final StateAccess stateAccess;

    public BucketIndexIngestService(
            @Value("${cmp.index.bucket.root:./data/index-bucket}") String rootDir,
            StateAccess stateAccess) {
        this.store = new com.cmp.index.FileBucketIndexStore(rootDir);
        this.stateAccess = stateAccess;
    }

    public void ingest(BucketUploadRequest req) {
        Objects.requireNonNull(req);
        var entries = req.entries.stream()
                .map(e -> new BucketIndexStore.Entry(e.lB64, e.dB64))
                .collect(Collectors.toList());
        store.appendBatch(req.dsId, req.utB64, entries);
    }

    public SearchBucketResponse search(SearchBucketRequest req) {
        byte[] kw = BucketKeyDerivation.b64d(req.kwB64);
        byte[] st = BucketKeyDerivation.b64d(req.startStateB64);

        int maxStates = req.maxStates != null ? req.maxStates : Integer.MAX_VALUE;
        Set<String> out = new LinkedHashSet<>();
        int touched = 0;

        byte[] curr = st;
        for (int i = 0; i < maxStates; i++) {

            byte[] ut = BucketKeyDerivation.ut(kw, curr);
            String utB64 = BucketKeyDerivation.b64(ut);
            byte[] k1 = BucketKeyDerivation.k1(kw, curr);
            byte[] k2 = BucketKeyDerivation.k2(kw, curr);


            var bucket = store.scanBucket(req.dsId, utB64);
            long t = 0L;
            for (var e : bucket) {
                String expectLB64 = BucketKeyDerivation.b64(BucketKeyDerivation.label(k1, t));
                if (!expectLB64.equals(e.lB64)) {
                    t++;
                    continue;
                }
                byte[] mask = BucketKeyDerivation.docMask(k2, t);
                byte[] masked = BucketKeyDerivation.b64d(e.dB64);
                byte[] plain = BucketKeyDerivation.xorBytes(masked, mask);
                String ind = new String(plain, StandardCharsets.UTF_8);
                out.add(ind);
                t++;
            }
            touched++;


            Optional<byte[]> skOpt = stateAccess.getSkForState(req.dsId, curr);
            if (skOpt.isEmpty()) break;
            byte[] sk = skOpt.get();
            if (sk.length == 0) break;
            byte[] next = xor(sk, h2(curr));
            curr = next;
        }

        var resp = new SearchBucketResponse();
        resp.dsId = req.dsId;
        resp.batchesTouched = touched;
        resp.docIds.addAll(out);
        return resp;
    }


    private static byte[] h2(byte[] st) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec("CMP|H2|".getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
            return mac.doFinal(st);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("H2 failure", e);
        }
    }

    private static byte[] xor(byte[] a, byte[] b) {
        byte[] out = new byte[Math.min(a.length, b.length)];
        for (int i = 0; i < out.length; i++) out[i] = (byte) (a[i] ^ b[i]);
        return out;
    }
}
