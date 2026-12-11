package com.honeyswitch.proxy;

import java.util.concurrent.ConcurrentHashMap;

/**
 * Fixed-window rate limit per client IP: at most {@code limit} requests in each 60-second window.
 * A limit of 0 or less turns it off.
 */
public class RateLimiter {

  static final long WINDOW_MS = 60_000;
  private static final int MAX_TRACKED_IPS = 100_000;

  private record Window(long start, int count) {}

  private final int limit;
  private final ConcurrentHashMap<String, Window> windows = new ConcurrentHashMap<>();

  public RateLimiter(int limit) {
    this.limit = limit;
  }

  public boolean allow(String ip) {
    return allow(ip, System.currentTimeMillis());
  }

  boolean allow(String ip, long nowMs) {
    if (limit <= 0) return true;
    if (windows.size() > MAX_TRACKED_IPS) {
      // drop finished windows so a flood of distinct IPs cannot grow the map forever
      windows.values().removeIf(w -> nowMs - w.start() >= WINDOW_MS);
    }
    // compute() runs atomically per key, so concurrent requests from one IP are counted exactly
    Window w =
        windows.compute(
            ip,
            (k, old) ->
                old == null || nowMs - old.start() >= WINDOW_MS
                    ? new Window(nowMs, 1)
                    : new Window(old.start(), old.count() + 1));
    return w.count() <= limit;
  }
}
