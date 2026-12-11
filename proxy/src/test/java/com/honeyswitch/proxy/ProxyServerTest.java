package com.honeyswitch.proxy;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

class ProxyServerTest {

  @Test
  void chromeClientHintIsSkippedButWouldOtherwiseMatch() {
    String secChUa = "\"Chromium\";v=\"158\", \"Not.A/Brand\";v=\"24\"";
    assertTrue(Detector.isMalicious(secChUa)); // the reason the header must be skipped
    assertTrue(ProxyServer.isSkippedHeader("sec-ch-ua"));
    assertTrue(ProxyServer.isSkippedHeader("sec-fetch-mode"));
  }

  @Test
  void userControlledHeadersAreStillInspected() {
    assertFalse(ProxyServer.isSkippedHeader("user-agent"));
    assertFalse(ProxyServer.isSkippedHeader("referer"));
    assertFalse(ProxyServer.isSkippedHeader("cookie"));
  }
}
