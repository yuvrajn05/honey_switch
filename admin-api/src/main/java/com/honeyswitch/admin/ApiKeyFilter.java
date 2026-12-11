package com.honeyswitch.admin;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Every /api request must send the admin key in the X-API-Key header. The attack log holds
 * attacker IPs and payloads, so it is not public. The health endpoint stays open for probes.
 */
@Component
public class ApiKeyFilter extends OncePerRequestFilter {

  private final byte[] key;

  public ApiKeyFilter(@Value("${admin.api-key:}") String key) {
    if (key.isBlank()) {
      throw new IllegalStateException("ADMIN_API_KEY is not set");
    }
    this.key = key.getBytes(StandardCharsets.UTF_8);
  }

  @Override
  protected boolean shouldNotFilter(HttpServletRequest request) {
    return !request.getRequestURI().startsWith("/api/");
  }

  @Override
  protected void doFilterInternal(
      HttpServletRequest request, HttpServletResponse response, FilterChain chain)
      throws ServletException, IOException {
    String given = request.getHeader("X-API-Key");
    // constant-time compare, so response timing does not leak the key
    if (given == null || !MessageDigest.isEqual(key, given.getBytes(StandardCharsets.UTF_8))) {
      response.sendError(HttpServletResponse.SC_UNAUTHORIZED, "missing or wrong X-API-Key");
      return;
    }
    chain.doFilter(request, response);
  }
}
