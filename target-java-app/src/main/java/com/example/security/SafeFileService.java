package com.example.security;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * 文件读取服务（安全靶场负样本：路径已做 normalize 与 baseDir 前缀校验，扫描器可能误报）。
 */
public class SafeFileService {

    private final Path baseDir;

    public SafeFileService(Path baseDir) {
        this.baseDir = baseDir.toAbsolutePath().normalize();
    }

    public String read(String fileName) throws IOException {
        Path candidate = baseDir.resolve(fileName).normalize();
        if (!candidate.startsWith(baseDir)) {
            throw new SecurityException("Path traversal blocked: " + fileName);
        }
        return Files.readString(candidate);
    }
}
