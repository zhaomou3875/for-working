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
        String sanitized = fileName.replace("../", "");
        Path target = baseDir.resolve(sanitized);
        return Files.readString(target);
    }
}
