package com.honeyswitch.proxy;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.junit.jupiter.api.Test;

/** Detection rules. Measured on a labelled set in eval/README.md. */
class DetectorTest {

  @ParameterizedTest
  @ValueSource(
      strings = {
        "1' OR '1'='1",
        "admin'--",
        "1; DROP TABLE users",
        "UNION SELECT password FROM users",
        "<script>alert(1)</script>",
        "<img src=x onerror=alert(1)>",
        "javascript:alert(document.cookie)",
        "${jndi:ldap://evil/a}",
        "Runtime.getRuntime().exec('id')",
        // previously missed
        "| cat /etc/passwd",
        "&& whoami",
        " or 2 > 1",
        "1 or sleep(5)#",
        "uni/**/on sel/**/ect",
        "$(id)",
        "`uname -a`",
        "<object data=x.swf>",
        "../../../../etc/passwd",
        // encoded
        "%27%20OR%20%271%27%3D%271",
        "&#x3c;script&#x3e;alert(1)&#x3c;/script&#x3e;",
      })
  void flagsCommonAttacks(String input) {
    assertTrue(Detector.isMalicious(input));
  }

  @ParameterizedTest
  @ValueSource(
      strings = {
        "alice",
        "alice@example.com",
        "2026-12-11",
        "blue running shoes",
        "",
        // previously flagged: apostrophes and semicolons in normal text
        "O'Brien",
        "D'Souza",
        "Can't log in",
        "Flat 4; ring twice",
        "Select the blue option and click save",
        "Update: the order is fine now",
        "black and it is fine",
        "cat food",
        "50% off",
      })
  void passesPlainInput(String input) {
    assertFalse(Detector.isMalicious(input));
  }

  @Test
  void nullIsClean() {
    assertFalse(Detector.isMalicious(null));
  }

  @ParameterizedTest
  @CsvSource(
      delimiter = '|',
      value = {
        "1' OR '1'='1 | SQL Injection",
        "<script>x</script> | XSS",
        "${7*7} | RCE",
        "../../etc/passwd | Path Traversal",
      })
  void labelsAttackType(String input, String expected) {
    assertEquals(expected, Detector.attackType(input));
  }

  @Test
  void noTypeForCleanInput() {
    assertNull(Detector.attackType("hello"));
  }

  @Test
  void normaliseDecodesUrlEntitiesAndComments() {
    assertEquals("<b> or 1", Detector.normalise("%3Cb&#62;/**/or/**/1").replace("  ", " ").trim());
    assertEquals("100%", Detector.normalise("100%")); // invalid URL encoding is left alone
  }
}
