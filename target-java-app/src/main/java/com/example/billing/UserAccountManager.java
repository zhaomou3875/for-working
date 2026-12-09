package com.example.billing;

/**
 * 用户账户资金管理器：维护余额变更、冻结状态拦截与转账异常回滚不变量。
 */
public class UserAccountManager {

    private final String accountId;
    private long balanceCents;
    private boolean frozen;

    public UserAccountManager(String accountId, long initialBalanceCents) {
        if (accountId == null || accountId.isBlank()) {
            throw new IllegalArgumentException("accountId must not be blank");
        }
        if (initialBalanceCents < 0) {
            throw new IllegalArgumentException("initialBalanceCents must be non-negative");
        }
        this.accountId = accountId;
        this.balanceCents = initialBalanceCents;
        this.frozen = false;
    }

    /** 账户充值（单位：分），使用 Math.addExact 防止长整型溢出。 */
    public void deposit(long amountCents) {
        ensureActive();
        if (amountCents <= 0) {
            throw new IllegalArgumentException("deposit amount must be positive");
        }
        balanceCents = Math.addExact(balanceCents, amountCents);
    }

    /** 账户扣款，余额不足或已冻结时拒绝操作。 */
    public void withdraw(long amountCents) {
        ensureActive();
        if (amountCents <= 0) {
            throw new IllegalArgumentException("withdraw amount must be positive");
        }
        if (amountCents > balanceCents) {
            throw new IllegalStateException("Insufficient balance");
        }
        balanceCents -= amountCents;
    }

    /**
     * 向目标账户转账：若目标账户入账失败（例如已冻结），自动回滚转出方扣款，保证资金守恒。
     */
    public void transferTo(UserAccountManager target, long amountCents) {
        if (target == null) {
            throw new IllegalArgumentException("target account must not be null");
        }
        if (target == this) {
            throw new IllegalArgumentException("Cannot transfer to same account");
        }
        this.withdraw(amountCents);
        try {
            target.deposit(amountCents);
        } catch (RuntimeException ex) {
            // 补偿回滚，确保不会出现扣款成功但入账失败的资金黑洞
            this.balanceCents = Math.addExact(this.balanceCents, amountCents);
            throw ex;
        }
    }

    public void freeze() {
        this.frozen = true;
    }

    public void unfreeze() {
        this.frozen = false;
    }

    private void ensureActive() {
        if (frozen) {
            throw new IllegalStateException("Account is frozen: " + accountId);
        }
    }

    public String getAccountId() {
        return accountId;
    }

    public long getBalanceCents() {
        return balanceCents;
    }

    public boolean isFrozen() {
        return frozen;
    }
}
