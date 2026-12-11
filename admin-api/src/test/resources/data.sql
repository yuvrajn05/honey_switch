INSERT INTO security_logs (ip_address, request_uri, method, query_string, user_agent, timestamp, attack_type) VALUES
('10.0.0.1', '/api/users', 'GET', 'q=1'' OR ''1''=''1', 'curl', '2026-01-01 10:00:00', 'SQL Injection'),
('10.0.0.1', '/api/users', 'GET', 'q=<script>', 'curl', '2026-01-01 10:01:00', 'XSS'),
('10.0.0.2', '/search', 'GET', 'q=;cat /etc/passwd', 'sqlmap', '2026-01-01 10:02:00', 'RCE'),
('10.0.0.1', '/login', 'POST', NULL, 'curl', '2026-01-01 10:03:00', 'SQL Injection');
