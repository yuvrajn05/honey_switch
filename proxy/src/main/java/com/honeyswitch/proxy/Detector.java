package com.honeyswitch.proxy;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Decides whether a request value looks like an attack, with regex rules.
 *
 * <p>Each value is checked as sent and after decoding (URL encoding, HTML numeric entities, SQL
 * comments), so encoded payloads are caught too. The rules look for attack structure, not single
 * characters: a lone apostrophe ("O'Brien") or semicolon is not an attack, a quote followed by
 * {@code OR}/{@code UNION}/a comment is.
 */
public final class Detector {

  private record Rule(String type, Pattern pattern) {}

  private static Rule rule(String type, String regex) {
    return new Rule(type, Pattern.compile(regex, Pattern.CASE_INSENSITIVE | Pattern.DOTALL));
  }

  // any quote an attacker can use to break out of a string literal
  private static final String Q = "['\"`‘’]";
  private static final String SHELL_COMMANDS =
      "cat|ls|id|whoami|uname|echo|ping|curl|wget|nc|ncat|netcat|bash|sh|zsh|python[23]?|perl|php"
          + "|ruby|nslookup|sleep|rm|chmod|chown|kill|ifconfig|ipconfig|cmd|powershell";

  private static final List<Rule> RULES =
      List.of(
          // ── SQL injection ──
          // quote, then a boolean operator, comment, statement or comparison: ' OR 1=1, admin'--
          rule("SQL Injection", Q + "\\s*\\)*\\s*(or|and|xor|\\|\\||&&)\\b"),
          rule("SQL Injection", Q + "[\\s()]*(;|--|#|/\\*|=|union\\b|select\\b|having\\b|order\\s+by|group\\s+by)"),
          // tautologies without quotes: or 1=1, or a=a, or 2 > 1, or 2 between 1 and 3. The operand
          // must be a number, one letter or a quoted string, so "and it is" stays clean
          rule("SQL Injection", "\\b(or|and)\\s+\\(?(\\d+|\\w|['\"]\\w*['\"])\\)?\\s*(=|<|>|\\bbetween\\b)"),
          rule("SQL Injection", "\\bunion\\b(\\s+all)?\\s+select\\b|\\bselect\\b.+\\bfrom\\b"),
          rule(
              "SQL Injection",
              "\\b(insert\\s+into|delete\\s+from|drop\\s+(table|database)|update\\s+\\w+\\s+set"
                  + "|alter\\s+table|xp_cmdshell|information_schema|waitfor\\s+delay"
                  + "|declare\\s+@\\w+|exec(ute)?\\s+(xp_?|sp_|immediate)|grant\\s+\\w+\\s+to)\\b"),
          rule("SQL Injection", "\\(\\s*select\\b"),
          // stacked query: ; DROP TABLE ...
          rule("SQL Injection", ";\\s*(select|insert|update|delete|drop|alter|create|exec|shutdown|declare)\\b"),
          // time-based and string-building functions used in blind injection
          rule("SQL Injection", "\\b(sleep|benchmark|pg_sleep|load_file|char|concat|elt|extractvalue|updatexml)\\s*\\("),
          rule("SQL Injection", "/\\*|@@\\w+|\\b0x[0-9a-f]{8,}"),

          // ── XSS ──
          rule(
              "XSS",
              "<\\s*/?\\s*(script|iframe|img|svg|object|embed|applet|meta|link|style|base|form|layer"
                  + "|xml|frame|frameset|body|input|video|audio|details|math|a|div|html)\\b"),
          // any markup: "<" directly followed by a letter, "!", "/" or "?" (so "< 5" stays clean)
          rule("XSS", "<[!/?]?[a-z]"),
          rule("XSS", "(javascript|vbscript|livescript)\\s*:|data\\s*:\\s*text/html|-moz-binding|behavior\\s*:\\s*url|expression\\s*\\("),
          rule("XSS", "\\bon\\w+\\s*=|\\b(alert|prompt|confirm|eval)\\s*\\(|\\b(document|window)\\.\\w"),

          // ── Command injection / RCE ──
          // command substitution and shell variables: $(id), `id`, $((1+1)), $IFS, ${...}, #{...}
          rule("RCE", "\\$\\(|`[^`]+`|\\$IFS|\\$\\{|#\\{"),
          // a separator followed by a shell command: ; cat /etc/passwd, | id, && whoami
          rule("RCE", "(;|&|\\||\\n)\\s*(" + SHELL_COMMANDS + ")\\b"),
          rule("RCE", "\\b(exec|system|passthru|shell_exec|popen|proc_open)\\s*\\(|Runtime\\.|ProcessBuilder"),

          // ── Path traversal (reading files outside the web root) ──
          rule("Path Traversal", "\\.\\.[/\\\\]|/etc/(passwd|shadow|hosts)\\b"));

  private static final Pattern ENTITY = Pattern.compile("&#(x?)([0-9a-f]+);?", Pattern.CASE_INSENSITIVE);
  private static final Pattern NAMED_ENTITY = Pattern.compile("&(lt|gt|quot|apos|amp);", Pattern.CASE_INSENSITIVE);
  private static final Pattern SQL_COMMENT = Pattern.compile("/\\*.*?\\*/", Pattern.DOTALL);

  private Detector() {}

  /** True if the value matches any attack rule. A null value is clean. */
  public static boolean isMalicious(String input) {
    return input != null && attackType(input) != null;
  }

  /** The type of the first rule that matches (e.g. "SQL Injection"), or null if none does. */
  public static String attackType(String input) {
    if (input == null) return null;
    String decoded = normalise(input);
    for (Rule r : RULES) {
      if (r.pattern().matcher(input).find() || r.pattern().matcher(decoded).find()) return r.type();
    }
    return null;
  }

  /** URL-decode (twice, for double encoding), decode HTML entities, turn SQL comments into spaces. */
  static String normalise(String s) {
    for (int i = 0; i < 2; i++) {
      try {
        s = URLDecoder.decode(s, StandardCharsets.UTF_8);
      } catch (IllegalArgumentException e) {
        break; // not valid URL encoding (e.g. a lone "%"): keep what we have
      }
    }
    Matcher m = ENTITY.matcher(s);
    StringBuilder out = new StringBuilder();
    while (m.find()) {
      int code;
      try {
        code = Integer.parseInt(m.group(2), m.group(1).isEmpty() ? 10 : 16);
      } catch (NumberFormatException e) {
        code = -1;
      }
      String replacement = Character.isValidCodePoint(code) ? new String(Character.toChars(code)) : m.group();
      m.appendReplacement(out, Matcher.quoteReplacement(replacement));
    }
    m.appendTail(out);
    s = NAMED_ENTITY.matcher(out).replaceAll(e -> switch (e.group(1).toLowerCase()) {
          case "lt" -> "<";
          case "gt" -> ">";
          case "quot" -> "\"";
          case "apos" -> "'";
          default -> "&";
        });
    return SQL_COMMENT.matcher(s).replaceAll(" ");
  }
}
