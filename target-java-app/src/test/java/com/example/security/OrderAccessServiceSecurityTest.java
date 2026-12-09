package com.example.security;

import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThatThrownBy;

@Tag("security-poc")
class OrderAccessServiceSecurityTest {

    private final OrderAccessService service = new OrderAccessService();

    @Test
    void blocksOtherUserOrderAccess() {
        assertThatThrownBy(() -> service.getOrder("bob", "ORD-1"))
                .isInstanceOf(SecurityException.class);
    }
}
