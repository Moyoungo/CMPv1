package com.cmp.cloud;

import com.cmp.index.FileIndexStore;
import com.cmp.index.TombstoneStore;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.Bean;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

@SpringBootApplication
public class MockCloudServerApp {

    public static void main(String[] args) {
        SpringApplication.run(MockCloudServerApp.class, args);
    }

    @Bean
    public TombstoneStore tombstoneStore(@Value("${cmp.index.root:./data/index}") String rootDir) {
        try {
            Path dir = Paths.get(rootDir).toAbsolutePath().normalize();
            Files.createDirectories(dir);
            return new TombstoneStore(dir);
        } catch (Exception e) {
            throw new IllegalStateException("Init TombstoneStore failed at: " + rootDir, e);
        }
    }

    @Bean
    public FileIndexStore fileIndexStore(@Value("${cmp.index.root:./data/index}") String rootDir,
                                         TombstoneStore tombstoneStore) {
        try {
            Path dir = Paths.get(rootDir).toAbsolutePath().normalize();
            Files.createDirectories(dir);
            return new FileIndexStore(dir, tombstoneStore);
        } catch (Exception e) {
            throw new IllegalStateException("Init FileIndexStore failed at: " + rootDir, e);
        }
    }
}
