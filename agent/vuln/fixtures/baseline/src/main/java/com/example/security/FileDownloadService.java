package com.example.security;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * 文件下载服务（安全靶场样本：CWE-22 路径遍历）。
 */
public class FileDownloadService {

    private final Path baseDir;

    public FileDownloadService(Path baseDir) {
        this.baseDir = baseDir;
    }

    public String readFile(String fileName) throws IOException {
        Path target = baseDir.resolve(fileName);
        return Files.readString(target);
    }
}
