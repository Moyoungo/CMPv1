package com.cmp.cloud.audit;

import com.cmp.cloud.cap.CapConfig;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.springframework.stereotype.Service;

import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.time.Instant;

import static java.nio.file.StandardOpenOption.*;

@Service
public class CapAuditService {
    private final Path logFile;
    private final ObjectMapper om = new ObjectMapper();

    public CapAuditService(CapConfig cfg){
        try {
            Path dir = Paths.get(cfg.auditDir);
            Files.createDirectories(dir);
            this.logFile = dir.resolve("audit.log");
            if (!Files.exists(logFile)) Files.createFile(logFile);
        } catch (Exception e) {
            throw new RuntimeException("init audit dir failed", e);
        }
    }

    public synchronized void write(ObjectNode n){
        try (FileChannel ch = FileChannel.open(logFile, WRITE, APPEND)){
            n.put("ts", Instant.now().toString());
            byte[] b = (n.toString() + "\n").getBytes(StandardCharsets.UTF_8);
            ch.write(ByteBuffer.wrap(b));
            ch.force(true);
        } catch (Exception ignore){}
    }
}
