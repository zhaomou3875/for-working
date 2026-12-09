package com.example.security;

/**
 * 评论渲染服务（安全靶场样本：CWE-79 反射型 XSS）。
 */
public class CommentRenderer {

    public String render(String comment) {
        return "<div class=\"comment\">" + comment + "</div>";
    }
}
