package com.example.security;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class SafeSortServiceBusinessTest {

    private final SafeSortService service = new SafeSortService();

    @Test
    void allowsWhitelistedSortColumns() {
        assertThat(service.buildOrderBy("price")).contains("ORDER BY price");
        assertThat(service.buildOrderBy("created_at")).contains("ORDER BY created_at");
    }

    @Test
    void rejectsInjectedSortExpression() {
        assertThatThrownBy(() -> service.buildOrderBy("price; DROP TABLE orders"))
                .isInstanceOf(IllegalArgumentException.class);
    }
}
