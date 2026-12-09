package com.example.security;

import org.springframework.expression.ExpressionParser;
import org.springframework.expression.spel.standard.SpelExpressionParser;
import org.springframework.expression.spel.support.StandardEvaluationContext;

/**
 * 表达式求值服务（安全靶场样本：CWE-94 SpEL 注入）。
 */
public class SpelEvalService {

    private final ExpressionParser parser = new SpelExpressionParser();

    public Object evaluate(String expression) {
        return parser.parseExpression(expression).getValue(new StandardEvaluationContext());
    }
}
