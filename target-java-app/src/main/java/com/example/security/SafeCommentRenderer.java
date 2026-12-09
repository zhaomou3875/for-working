package com.example.security;

import org.springframework.web.util.HtmlUtils;

/**
 * 评论渲染服务（安全靶场负样本：输出前已做 HTML 转义）。
 */
public class SafeCommentRenderer {

    public String render(String comment) {
        return "<div class=\"comment\">" + HtmlUtils.htmlEscape(comment) + "</div>";
    }
}
