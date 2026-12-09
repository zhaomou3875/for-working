package com.example.billing;

import org.junit.jupiter.api.Test;
import java.math.BigDecimal;
import static org.junit.jupiter.api.Assertions.*;

public class OrderPricingServiceTest {

    @Test
    void testStandardOrderWithoutDiscounts() {
        OrderPricingService service = new OrderPricingService();
        OrderPricingService.PricingBreakdown result =
                service.calculateFinalPrice(new BigDecimal("100.00"), 2, false, null);
        assertEquals(new BigDecimal("200.00"), result.getSubtotal());
        assertEquals(new BigDecimal("200.00"), result.getDiscountedSubtotal());
        assertEquals(new BigDecimal("16.00"), result.getTax());
        assertEquals(new BigDecimal("216.00"), result.getFinalTotal());
    }

    @Test
    void testVipAndBulkDiscountWithCoupon() {
        OrderPricingService service = new OrderPricingService();
        OrderPricingService.Coupon coupon = new OrderPricingService.Coupon(
                "SAVE20", new BigDecimal("20.00"), new BigDecimal("100.00"), true);
        OrderPricingService.PricingBreakdown result =
                service.calculateFinalPrice(new BigDecimal("50.00"), 10, true, coupon);
        assertEquals(new BigDecimal("500.00"), result.getSubtotal());
        assertEquals(new BigDecimal("355.00"), result.getDiscountedSubtotal());
        assertEquals(new BigDecimal("28.40"), result.getTax());
        assertEquals(new BigDecimal("383.40"), result.getFinalTotal());
    }

    @Test
    void testCouponExceedsSubtotalClampedToZero() {
        OrderPricingService service = new OrderPricingService();
        OrderPricingService.Coupon coupon = new OrderPricingService.Coupon(
                "BIG100", new BigDecimal("100.00"), new BigDecimal("50.00"), true);
        OrderPricingService.PricingBreakdown result =
                service.calculateFinalPrice(new BigDecimal("50.00"), 1, false, coupon);
        assertEquals(new BigDecimal("0.00"), result.getDiscountedSubtotal());
        assertEquals(new BigDecimal("0.00"), result.getTax());
        assertEquals(new BigDecimal("0.00"), result.getFinalTotal());
    }

    @Test
    void testValidationErrorsAndInactiveCoupon() {
        OrderPricingService service = new OrderPricingService();
        assertThrows(IllegalArgumentException.class,
                () -> service.calculateFinalPrice(new BigDecimal("-1.00"), 1, false, null));
        assertThrows(IllegalArgumentException.class,
                () -> service.calculateFinalPrice(new BigDecimal("10.00"), 0, false, null));

        OrderPricingService.Coupon inactive = new OrderPricingService.Coupon(
                "OLD", new BigDecimal("5.00"), new BigDecimal("10.00"), false);
        assertThrows(IllegalStateException.class,
                () -> service.calculateFinalPrice(new BigDecimal("20.00"), 1, false, inactive));

        OrderPricingService.Coupon minNotMet = new OrderPricingService.Coupon(
                "MIN200", new BigDecimal("5.00"), new BigDecimal("200.00"), true);
        assertThrows(IllegalArgumentException.class,
                () -> service.calculateFinalPrice(new BigDecimal("20.00"), 1, false, minNotMet));
    }
}
