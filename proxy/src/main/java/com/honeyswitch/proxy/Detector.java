package com.honeyswitch.proxy;

import java.util.regex.Pattern;

/** Decides whether a request value looks like an attack (regex rules). */
public final class Detector {

  static final Pattern SQL_INJECTION =
      Pattern.compile(
          "(?i)(\\b(select|insert|delete|drop|update|alter|union)\\b\\s+.+)|(\\bor\\b\\s+\\d+=\\d+)|(--)|('|;)");
  static final Pattern XSS =
      Pattern.compile(
          "(?i).*(<script|javascript:|on\\w+\\s*=|<iframe|<img|alert\\(|eval\\(|document\\.|window\\.).*");
  static final Pattern RCE =
      Pattern.compile(
          "(?i).*(\\$\\{|#\\{|\\bexec\\b|\\beval\\b|\\bsystem\\b|Process\\.|Runtime\\.).*");

  private Detector() {}

  /** True if the value matches any attack rule. A null value is clean. */
  public static boolean isMalicious(String input) {
    if (input == null) return false;
    return SQL_INJECTION.matcher(input).find()
        || XSS.matcher(input).find()
        || RCE.matcher(input).find();
  }

  /** The label stored with a logged attack: the first rule that matches, else "Unknown". */
  public static String attackType(String input) {
    if (SQL_INJECTION.matcher(input).find()) return "SQL Injection";
    if (XSS.matcher(input).find()) return "XSS";
    if (RCE.matcher(input).find()) return "RCE";
    return "Unknown";
  }
}
