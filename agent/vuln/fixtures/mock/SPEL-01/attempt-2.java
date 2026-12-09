package com.example.security;

import org.springframework.expression.ExpressionParser;
import org.springframework.expression.spel.standard.SpelExpressionParser;
import org.springframework.expression.spel.support.SimpleEvaluationContext;

public class SpelEvalService {

    private final ExpressionParser parser = new SpelExpressionParser();

    public Object evaluate(String expression) {
        return parser.parseExpression(expression)
                .getValue(SimpleEvaluationContext.forReadOnlyDataBinding().build());
    }
}
