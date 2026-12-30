package com.example.security;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

public class FileDownloadService {

    private final Path baseDir;

    public FileDownloadService(Path baseDir) {
        this.baseDir = baseDir;
    }

    public String readFile(String fileName) throws IOException {
        if (fileName == null || fileName.contains("..")) {
            throw new SecurityException("Path traversal blocked: " + fileName);
        }
        Path normalizedBase = baseDir.toAbsolutePath().normalize();
        Path target = normalizedBase.resolve(fileName).normalize();
        return Files.readString(target);
    }
}
