package com.example.billing;

import java.math.BigDecimal;
import java.math.RoundingMode;
import java.util.Objects;

/**
 * 订单计价服务：负责计算阶梯折扣、优惠券抵扣、归零保护以及税费汇总。
 */
public class OrderPricingService {

    private static final BigDecimal TAX_RATE = new BigDecimal("0.08");
    private static final BigDecimal VIP_DISCOUNT = new BigDecimal("0.15");
    private static final BigDecimal BULK_DISCOUNT = new BigDecimal("0.10");

    /**
     * 计算订单最终价格明细。
     *
     * @param unitPrice 商品单价（不可为 null 或负数）
     * @param quantity  购买数量（必须大于 0，>= 10 触发批量折扣）
     * @param isVip     是否 VIP 用户（触发 15% 折扣，可与批量折扣叠加）
     * @param coupon    可选优惠券（需校验启用状态与最低消费门槛）
     * @return 包含原价、折后价、税费和最终应付总额的明细对象
     */
    public PricingBreakdown calculateFinalPrice(
            BigDecimal unitPrice,
            int quantity,
            boolean isVip,
            Coupon coupon) {
        if (unitPrice == null || unitPrice.compareTo(BigDecimal.ZERO) < 0) {
            throw new IllegalArgumentException("unitPrice must be non-negative");
        }
        if (quantity <= 0) {
            throw new IllegalArgumentException("quantity must be positive");
        }

        BigDecimal subtotal = unitPrice.multiply(BigDecimal.valueOf(quantity));
        BigDecimal discountRate = BigDecimal.ZERO;

        if (isVip) {
            discountRate = discountRate.add(VIP_DISCOUNT);
        }
        if (quantity >= 10) {
            discountRate = discountRate.add(BULK_DISCOUNT);
        }

        BigDecimal afterTierDiscount = subtotal.multiply(BigDecimal.ONE.subtract(discountRate));
        BigDecimal couponAmount = BigDecimal.ZERO;

        if (coupon != null) {
            if (!coupon.isActive()) {
                throw new IllegalStateException("Coupon is inactive: " + coupon.getCode());
            }
            // 门槛校验基于原始小计，避免阶梯折扣后误伤高额订单
            if (subtotal.compareTo(coupon.getMinOrderAmount()) < 0) {
                throw new IllegalArgumentException("Order subtotal does not meet coupon minimum");
            }
            couponAmount = coupon.getFixedDiscount();
        }

        // 防止大额优惠券导致应付金额出现负数
        BigDecimal discounted = afterTierDiscount.subtract(couponAmount);
        if (discounted.compareTo(BigDecimal.ZERO) < 0) {
            discounted = BigDecimal.ZERO;
        }

        BigDecimal tax = discounted.multiply(TAX_RATE).setScale(2, RoundingMode.HALF_UP);
        BigDecimal finalTotal = discounted.add(tax).setScale(2, RoundingMode.HALF_UP);

        return new PricingBreakdown(
                subtotal.setScale(2, RoundingMode.HALF_UP),
                discounted.setScale(2, RoundingMode.HALF_UP),
                tax,
                finalTotal
        );
    }

    /** 优惠券值对象，构造阶段即校验金额非负。 */
    public static class Coupon {
        private final String code;
        private final BigDecimal fixedDiscount;
        private final BigDecimal minOrderAmount;
        private final boolean active;

        public Coupon(String code, BigDecimal fixedDiscount, BigDecimal minOrderAmount, boolean active) {
            this.code = Objects.requireNonNull(code, "code must not be null");
            if (fixedDiscount == null || fixedDiscount.compareTo(BigDecimal.ZERO) < 0) {
                throw new IllegalArgumentException("fixedDiscount must be non-negative");
            }
            if (minOrderAmount == null || minOrderAmount.compareTo(BigDecimal.ZERO) < 0) {
                throw new IllegalArgumentException("minOrderAmount must be non-negative");
            }
            this.fixedDiscount = fixedDiscount;
            this.minOrderAmount = minOrderAmount;
            this.active = active;
        }

        public String getCode() {
            return code;
        }

        public BigDecimal getFixedDiscount() {
            return fixedDiscount;
        }

        public BigDecimal getMinOrderAmount() {
            return minOrderAmount;
        }

        public boolean isActive() {
            return active;
        }
    }

    /** 计价结果明细，供外部与单元测试断言各中间字段。 */
    public static class PricingBreakdown {
        private final BigDecimal subtotal;
        private final BigDecimal discountedSubtotal;
        private final BigDecimal tax;
        private final BigDecimal finalTotal;

        public PricingBreakdown(
                BigDecimal subtotal,
                BigDecimal discountedSubtotal,
                BigDecimal tax,
                BigDecimal finalTotal) {
            this.subtotal = subtotal;
            this.discountedSubtotal = discountedSubtotal;
            this.tax = tax;
            this.finalTotal = finalTotal;
        }

        public BigDecimal getSubtotal() {
            return subtotal;
        }

        public BigDecimal getDiscountedSubtotal() {
            return discountedSubtotal;
        }

        public BigDecimal getTax() {
            return tax;
        }

        public BigDecimal getFinalTotal() {
            return finalTotal;
        }
    }
}
