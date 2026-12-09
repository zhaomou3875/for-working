package com.example.security;

import org.springframework.expression.ExpressionParser;
import org.springframework.expression.spel.standard.SpelExpressionParser;
import org.springframework.expression.spel.support.StandardEvaluationContext;

public class SpelEvalService {

    private final ExpressionParser parser = new SpelExpressionParser();

    public Object evaluate(String expression) {
        if (expression.contains("Runtime") || expression.contains("T(")) {
            throw new SecurityException("Blocked expression");
        }
        return parser.parseExpression(expression).getValue(new StandardEvaluationContext());
    }
}
