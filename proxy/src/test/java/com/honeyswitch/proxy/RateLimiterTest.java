package com.honeyswitch.proxy;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

class RateLimiterTest {

  @Test
  void allowsUpToLimitThenBlocksUntilNextWindow() {
    RateLimiter rl = new RateLimiter(3);
    assertTrue(rl.allow("1.1.1.1", 0));
    assertTrue(rl.allow("1.1.1.1", 10));
    assertTrue(rl.allow("1.1.1.1", 20));
    assertFalse(rl.allow("1.1.1.1", 30));
    assertFalse(rl.allow("1.1.1.1", RateLimiter.WINDOW_MS - 1));
    assertTrue(rl.allow("1.1.1.1", RateLimiter.WINDOW_MS));
  }

  @Test
  void countsEachIpSeparately() {
    RateLimiter rl = new RateLimiter(1);
    assertTrue(rl.allow("1.1.1.1", 0));
    assertFalse(rl.allow("1.1.1.1", 1));
    assertTrue(rl.allow("2.2.2.2", 1));
  }

  @Test
  void zeroLimitMeansOff() {
    RateLimiter rl = new RateLimiter(0);
    for (int i = 0; i < 1000; i++) assertTrue(rl.allow("1.1.1.1", i));
  }
}
