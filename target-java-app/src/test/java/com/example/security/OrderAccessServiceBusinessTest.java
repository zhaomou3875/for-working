package com.example.security;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class OrderAccessServiceBusinessTest {

    private final OrderAccessService service = new OrderAccessService();

    @Test
    void ownerCanReadOrder() {
        assertThat(service.getOrder("alice", "ORD-1")).contains("alice");
    }

    @Test
    void unknownOrderIsRejected() {
        assertThatThrownBy(() -> service.getOrder("alice", "ORD-404"))
                .isInstanceOf(IllegalArgumentException.class);
    }
}
