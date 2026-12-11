package com.honeyswitch.admin;

import java.util.List;
import java.util.Map;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api")
public class AttackController {

  private static final int MAX_LIMIT = 500;

  private final AttackRepository repo;

  public AttackController(AttackRepository repo) {
    this.repo = repo;
  }

  @GetMapping("/attacks")
  public List<AttackRepository.Attack> attacks(
      @RequestParam(defaultValue = "50") int limit,
      @RequestParam(required = false) String type,
      @RequestParam(required = false) String ip) {
    return repo.recent(clamp(limit), type, ip);
  }

  @GetMapping("/stats/summary")
  public Map<String, Object> summary() {
    return Map.of("totalAttacks", repo.total(), "byType", repo.countByType());
  }

  @GetMapping("/stats/top-ips")
  public List<AttackRepository.Count> topIps(@RequestParam(defaultValue = "10") int limit) {
    return repo.topIps(clamp(limit));
  }

  private static int clamp(int limit) {
    return Math.max(1, Math.min(limit, MAX_LIMIT));
  }
}
