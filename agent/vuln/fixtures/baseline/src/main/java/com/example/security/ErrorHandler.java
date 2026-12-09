package com.example.security;

/**
 * 错误响应服务（安全靶场样本：CWE-209 错误信息泄露）。
 */
public class ErrorHandler {

    public String toResponse(Exception exception) {
        return exception.getClass().getName() + ": " + exception.getMessage();
    }
}
