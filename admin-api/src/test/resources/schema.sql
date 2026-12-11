-- Same columns as db/setup_db.sql, in H2-compatible SQL
CREATE TABLE security_logs (
    id INT AUTO_INCREMENT PRIMARY KEY,
    ip_address VARCHAR(45) NOT NULL,
    request_uri VARCHAR(255) NOT NULL,
    method VARCHAR(10) NOT NULL,
    query_string TEXT,
    parameters TEXT,
    request_body TEXT,
    user_agent VARCHAR(255),
    timestamp TIMESTAMP NOT NULL,
    attack_type VARCHAR(50) NOT NULL
);
