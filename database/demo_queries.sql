-- =====================================================================
-- SESSION HIJACKING DETECTION AND PREVENTION SYSTEM
-- Demonstration & Verification SQL Queries
-- Use in MySQL Workbench or MySQL CLI:
--   mysql -u root -p session_hijack_db < database/demo_queries.sql
-- =====================================================================

USE session_hijack_db;

-- =====================================================================
-- 1. SHOW ALL FIVE TABLES
-- =====================================================================
SHOW TABLES;

-- Inspect structure of each table
DESCRIBE users;
DESCRIBE sessions;
DESCRIBE audit_log;
DESCRIBE honey_tokens;
DESCRIBE hijack_attempts;

-- =====================================================================
-- 2. SHOW ALL REGISTERED USERS
-- (Passwords stored strictly as salted SHA-256 hashes)
-- =====================================================================
SELECT 
    user_id,
    username,
    password_hash,
    password_salt,
    is_active,
    created_at
FROM users
ORDER BY user_id ASC;

-- =====================================================================
-- 3. SHOW THE LATEST SESSIONS (Legitimate user logins)
-- =====================================================================
SELECT 
    s.session_id,
    u.username,
    s.ip_address,
    s.location,
    s.browser,
    s.operating_system,
    s.is_active,
    s.created_at,
    s.last_activity,
    s.expires_at,
    s.revoked_at
FROM sessions s
JOIN users u ON s.user_id = u.user_id
ORDER BY s.created_at DESC
LIMIT 10;

-- =====================================================================
-- 4. CONFIRM EXACTLY 30 HONEY TOKENS EXIST
-- =====================================================================
SELECT 
    COUNT(*) AS total_honey_tokens,
    CASE WHEN COUNT(*) = 30 THEN 'PASS (Exactly 30 Decoys)' ELSE 'FAIL' END AS verification_status
FROM honey_tokens;

-- =====================================================================
-- 5. SHOW ALL 30 HONEY TOKENS AND THEIR TRIGGER STATUS
-- =====================================================================
SELECT 
    honey_token_id,
    token_hash,
    is_triggered,
    triggered_at,
    attempt_count,
    created_at
FROM honey_tokens
ORDER BY honey_token_id ASC;

-- =====================================================================
-- 6. SHOW ALL AUDIT-LOG SECURITY EVENTS (Latest 25)
-- =====================================================================
SELECT 
    audit_id,
    event_timestamp,
    event_type,
    username,
    session_reference,
    source_ip,
    source_location,
    browser,
    operating_system,
    risk_score,
    decision,
    reason
FROM audit_log
ORDER BY audit_id DESC
LIMIT 25;

-- =====================================================================
-- 7. SHOW FAILED LOGINS
-- =====================================================================
SELECT 
    audit_id,
    event_timestamp,
    username,
    source_ip,
    source_location,
    browser,
    decision,
    reason,
    details
FROM audit_log
WHERE event_type = 'LOGIN_FAILED'
ORDER BY audit_id DESC;

-- =====================================================================
-- 8. SHOW ALL DENIED ATTACKER ATTEMPTS
-- =====================================================================
SELECT 
    audit_id,
    event_timestamp,
    event_type,
    session_reference,
    source_ip,
    source_location,
    risk_score,
    decision,
    reason
FROM audit_log
WHERE decision = 'ACCESS_DENIED'
ORDER BY audit_id DESC;

-- =====================================================================
-- 9. SHOW MOSCOW REPLAY SIMULATION ATTEMPTS (Simulation 1)
-- =====================================================================
SELECT 
    attempt_id,
    event_timestamp,
    target_session_reference,
    attacker_ip,
    attacker_location,
    attacker_browser,
    risk_score,
    attack_type,
    detection_reason,
    decision
FROM hijack_attempts
WHERE attacker_location LIKE '%Moscow%' 
   OR attack_type = 'IMPOSSIBLE_TRAVEL'
ORDER BY attempt_id DESC;

-- =====================================================================
-- 10. SHOW HONEY-TOKEN DETECTIONS (Simulation 2)
-- =====================================================================
SELECT 
    attempt_id,
    event_timestamp,
    submitted_token_hash,
    attacker_ip,
    attacker_location,
    attacker_browser,
    risk_score,
    attack_type,
    detection_reason,
    decision
FROM hijack_attempts
WHERE attack_type = 'HONEY_TOKEN'
ORDER BY attempt_id DESC;

-- Also verify from audit_log:
SELECT 
    audit_id,
    event_timestamp,
    session_reference AS honey_token_submitted,
    source_ip,
    source_location,
    risk_score,
    decision,
    reason
FROM audit_log
WHERE event_type = 'HONEYPOT_TRIGGERED'
ORDER BY audit_id DESC;

-- =====================================================================
-- 11. SHOW THE LATEST HIJACK ATTEMPTS (All Replays & Intrusion Types)
-- =====================================================================
SELECT 
    attempt_id,
    event_timestamp,
    target_session_reference,
    submitted_token_hash,
    attacker_ip,
    attacker_location,
    risk_score,
    attack_type,
    detection_reason,
    decision
FROM hijack_attempts
ORDER BY attempt_id DESC
LIMIT 15;

-- =====================================================================
-- 12. SUMMARY METRICS / KPI DASHBOARD QUERY
-- Count total login attempts, denied attempts, and honey token triggers
-- =====================================================================
SELECT 
    (SELECT COUNT(*) FROM users) AS total_users,
    (SELECT COUNT(*) FROM sessions) AS total_sessions_created,
    (SELECT COUNT(*) FROM sessions WHERE is_active = TRUE) AS active_sessions,
    (SELECT COUNT(*) FROM sessions WHERE is_active = FALSE) AS revoked_sessions,
    (SELECT COUNT(*) FROM audit_log WHERE event_type LIKE 'LOGIN%') AS total_login_attempts,
    (SELECT COUNT(*) FROM audit_log WHERE event_type = 'LOGIN_SUCCESS') AS successful_logins,
    (SELECT COUNT(*) FROM audit_log WHERE event_type = 'LOGIN_FAILED') AS failed_logins,
    (SELECT COUNT(*) FROM hijack_attempts) AS total_hijack_attempts_evaluated,
    (SELECT COUNT(*) FROM audit_log WHERE decision = 'ACCESS_DENIED') AS total_denied_accesses,
    (SELECT COUNT(*) FROM honey_tokens WHERE is_triggered = TRUE) AS honey_tokens_triggered,
    (SELECT COUNT(*) FROM honey_tokens) AS total_honey_tokens_configured;
