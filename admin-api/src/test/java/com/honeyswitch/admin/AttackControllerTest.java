package com.honeyswitch.admin;

import static org.hamcrest.Matchers.hasSize;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.web.servlet.MockMvc;

/** Boots the whole app on an in-memory H2 database seeded from data.sql (4 attacks). */
@SpringBootTest
@AutoConfigureMockMvc
class AttackControllerTest {

  @Autowired MockMvc mvc;

  @Test
  void rejectsMissingOrWrongKey() throws Exception {
    mvc.perform(get("/api/attacks")).andExpect(status().isUnauthorized());
    mvc.perform(get("/api/attacks").header("X-API-Key", "nope"))
        .andExpect(status().isUnauthorized());
  }

  @Test
  void healthIsOpenForProbes() throws Exception {
    mvc.perform(get("/actuator/health"))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$.status").value("UP"));
  }

  @Test
  void listsAttacksNewestFirst() throws Exception {
    mvc.perform(get("/api/attacks").header("X-API-Key", "test-key"))
        .andExpect(status().isOk())
        .andExpect(jsonPath("$", hasSize(4)))
        .andExpect(jsonPath("$[0].requestUri").value("/login"))
        .andExpect(jsonPath("$[3].attackType").value("SQL Injection"));
  }

  @Test
  void filtersByTypeAndIpAndLimits() throws Exception {
    mvc.perform(get("/api/attacks?type=SQL Injection").header("X-API-Key", "test-key"))
        .andExpect(jsonPath("$", hasSize(2)));
    mvc.perform(get("/api/attacks?ip=10.0.0.2").header("X-API-Key", "test-key"))
        .andExpect(jsonPath("$", hasSize(1)))
        .andExpect(jsonPath("$[0].attackType").value("RCE"));
    mvc.perform(get("/api/attacks?limit=0").header("X-API-Key", "test-key"))
        .andExpect(jsonPath("$", hasSize(1)));
  }

  @Test
  void summarisesByType() throws Exception {
    mvc.perform(get("/api/stats/summary").header("X-API-Key", "test-key"))
        .andExpect(jsonPath("$.totalAttacks").value(4))
        .andExpect(jsonPath("$.byType[0].key").value("SQL Injection"))
        .andExpect(jsonPath("$.byType[0].count").value(2));
  }

  @Test
  void ranksTopIps() throws Exception {
    mvc.perform(get("/api/stats/top-ips?limit=1").header("X-API-Key", "test-key"))
        .andExpect(jsonPath("$", hasSize(1)))
        .andExpect(jsonPath("$[0].key").value("10.0.0.1"))
        .andExpect(jsonPath("$[0].count").value(3));
  }
}
