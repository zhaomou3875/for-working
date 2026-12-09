package com.example.billing;

import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

public class UserAccountManagerTest {

    @Test
    void testDepositWithdrawAndTransfer() {
        UserAccountManager alice = new UserAccountManager("A1", 1000L);
        UserAccountManager bob = new UserAccountManager("B1", 500L);

        alice.deposit(250L);
        assertEquals(1250L, alice.getBalanceCents());

        alice.transferTo(bob, 300L);
        assertEquals(950L, alice.getBalanceCents());
        assertEquals(800L, bob.getBalanceCents());
    }

    @Test
    void testFreezeRollbackAndGuardrails() {
        UserAccountManager alice = new UserAccountManager("A1", 1000L);
        UserAccountManager frozenTarget = new UserAccountManager("B2", 500L);
        frozenTarget.freeze();
        assertTrue(frozenTarget.isFrozen());

        assertThrows(IllegalStateException.class, () -> alice.transferTo(frozenTarget, 200L));
        assertEquals(1000L, alice.getBalanceCents());

        frozenTarget.unfreeze();
        assertFalse(frozenTarget.isFrozen());
        alice.transferTo(frozenTarget, 200L);
        assertEquals(700L, frozenTarget.getBalanceCents());
    }

    @Test
    void testInvalidOperations() {
        assertThrows(IllegalArgumentException.class, () -> new UserAccountManager(" ", 100L));
        assertThrows(IllegalArgumentException.class, () -> new UserAccountManager("A1", -1L));

        UserAccountManager account = new UserAccountManager("A1", 100L);
        assertThrows(IllegalArgumentException.class, () -> account.deposit(0L));
        assertThrows(IllegalArgumentException.class, () -> account.withdraw(0L));
        assertThrows(IllegalStateException.class, () -> account.withdraw(200L));
        assertThrows(IllegalArgumentException.class, () -> account.transferTo(null, 10L));
        assertThrows(IllegalArgumentException.class, () -> account.transferTo(account, 10L));
    }
}
