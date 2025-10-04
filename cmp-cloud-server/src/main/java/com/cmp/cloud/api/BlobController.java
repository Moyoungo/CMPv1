package com.cmp.cloud.api;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.ResponseEntity;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.*;

import javax.validation.constraints.Min;
import javax.validation.constraints.NotBlank;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

@RestController
@RequestMapping("/api/v1/blob")
@Validated
public class BlobController {

    private final Path blobRoot;

    public BlobController(@Value("${cloud.blob-root:blobs}") String root) throws Exception {
        this.blobRoot = Path.of(root).toAbsolutePath();
        Files.createDirectories(this.blobRoot);
    }

    @GetMapping("/{dsId}/{docId}")
    public ResponseEntity<String> get(
            @PathVariable @NotBlank String dsId,
            @PathVariable @NotBlank String docId,
            @RequestParam @Min(0) long version
    ) throws Exception {
        Path p = blobRoot.resolve(dsId).resolve(docId).resolve(version + ".b64");
        if (!Files.exists(p)) return ResponseEntity.notFound().build();
        String payload = Files.readString(p, StandardCharsets.UTF_8).trim();
        return ResponseEntity.ok(payload); // 形如 "nonceB64.ciphertextB64"
    }
}
