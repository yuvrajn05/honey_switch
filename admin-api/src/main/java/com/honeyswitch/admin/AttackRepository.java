package com.honeyswitch.admin;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;
import org.springframework.jdbc.core.DataClassRowMapper;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;

/** Read-only SQL over the security_logs table that the proxy writes to. */
@Repository
public class AttackRepository {

  public record Attack(
      long id,
      String ipAddress,
      String method,
      String requestUri,
      String queryString,
      String userAgent,
      String attackType,
      LocalDateTime timestamp) {}

  public record Count(String key, long count) {}

  private final JdbcTemplate jdbc;

  public AttackRepository(JdbcTemplate jdbc) {
    this.jdbc = jdbc;
  }

  /** Newest first. type and ip are optional exact-match filters. */
  public List<Attack> recent(int limit, String type, String ip) {
    StringBuilder sql =
        new StringBuilder(
            "SELECT id, ip_address, method, request_uri, query_string, user_agent, attack_type,"
                + " timestamp FROM security_logs WHERE 1=1");
    List<Object> args = new ArrayList<>();
    if (type != null && !type.isBlank()) {
      sql.append(" AND attack_type = ?");
      args.add(type);
    }
    if (ip != null && !ip.isBlank()) {
      sql.append(" AND ip_address = ?");
      args.add(ip);
    }
    sql.append(" ORDER BY timestamp DESC, id DESC LIMIT ?");
    args.add(limit);
    return jdbc.query(sql.toString(), new DataClassRowMapper<>(Attack.class), args.toArray());
  }

  public List<Count> countByType() {
    return jdbc.query(
        "SELECT attack_type AS \"key\", COUNT(*) AS \"count\" FROM security_logs"
            + " GROUP BY attack_type ORDER BY COUNT(*) DESC, attack_type",
        new DataClassRowMapper<>(Count.class));
  }

  public List<Count> topIps(int limit) {
    return jdbc.query(
        "SELECT ip_address AS \"key\", COUNT(*) AS \"count\" FROM security_logs"
            + " GROUP BY ip_address ORDER BY COUNT(*) DESC, ip_address LIMIT ?",
        new DataClassRowMapper<>(Count.class),
        limit);
  }

  public long total() {
    return jdbc.queryForObject("SELECT COUNT(*) FROM security_logs", Long.class);
  }
}
