package db;

import model.HoneyToken;
import model.User;
import util.TokenUtil;

import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.sql.*;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.*;

/**
 * Centralized MySQL Database Access Manager using JDBC.
 * Reads configuration from db.properties or environment variables.
 * Manages tables, user credentials, sessions, honey tokens, audit logs, and hijack attempts.
 */
public final class Db {

    private static final DateTimeFormatter ISO_FMT = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss")
            .withZone(ZoneId.systemDefault());

    private static String host = "localhost";
    private static int port = 3306;
    private static String dbName = "session_hijack_db";
    private static String user = "root";
    private static String pass = "";
    private static String url = "jdbc:mysql://localhost:3306/session_hijack_db?serverTimezone=UTC&allowPublicKeyRetrieval=true&useSSL=false";

    private static boolean driverLoaded = false;
    private static boolean initialized = false;

    static {
        loadConfig();
    }

    private Db() {}

    /**
     * Loads database configuration from environment variables or db.properties.
     */
    public static void loadConfig() {
        // 1. Check local db.properties
        Properties props = new Properties();
        try (InputStream in = new FileInputStream("db.properties")) {
            props.load(in);
            if (props.getProperty("db.host") != null) host = props.getProperty("db.host").trim();
            if (props.getProperty("db.port") != null) port = Integer.parseInt(props.getProperty("db.port").trim());
            if (props.getProperty("db.name") != null) dbName = props.getProperty("db.name").trim();
            if (props.getProperty("db.user") != null) user = props.getProperty("db.user").trim();
            if (props.getProperty("db.password") != null) pass = props.getProperty("db.password").trim();
            if (props.getProperty("db.url") != null) url = props.getProperty("db.url").trim();
            else {
                url = String.format("jdbc:mysql://%s:%d/%s?serverTimezone=UTC&allowPublicKeyRetrieval=true&useSSL=false", host, port, dbName);
            }
        } catch (IOException ignored) {
            // Falls back to defaults or environment variables
        }

        // 2. Environment variables take precedence if defined
        String envUrl = System.getenv("DB_URL");
        if (envUrl != null && !envUrl.isBlank()) url = envUrl.trim();
        String envUser = System.getenv("DB_USER");
        if (envUser != null && !envUser.isBlank()) user = envUser.trim();
        String envPass = System.getenv("DB_PASS");
        if (envPass != null) pass = envPass.trim();
        String envPassword = System.getenv("DB_PASSWORD");
        if (envPassword != null) pass = envPassword.trim();
        String envHost = System.getenv("DB_HOST");
        if (envHost != null && !envHost.isBlank()) host = envHost.trim();
        String envName = System.getenv("DB_NAME");
        if (envName != null && !envName.isBlank()) dbName = envName.trim();
    }

    private static synchronized void ensureDriver() {
        if (!driverLoaded) {
            try {
                Class.forName("com.mysql.cj.jdbc.Driver");
                driverLoaded = true;
            } catch (ClassNotFoundException e) {
                System.err.println("[CRITICAL ERROR] MySQL Connector/J driver not found on classpath!");
                System.err.println("Ensure lib/mysql-connector-j-*.jar is included in -cp.");
                throw new IllegalStateException("MySQL Driver missing", e);
            }
        }
    }

    /**
     * Obtains a live JDBC Connection to MySQL.
     * Reports clear diagnostic messages if connection fails.
     */
    public static Connection get() throws SQLException {
        ensureDriver();
        try {
            return DriverManager.getConnection(url, user, pass);
        } catch (SQLException e) {
            System.err.println("================================================================================");
            System.err.println(" [DATABASE CONNECTION ERROR] Unable to connect to MySQL!");
            System.err.println(" Target URL:  " + url);
            System.err.println(" Target User: " + user);
            System.err.println(" SQL Error:   " + e.getMessage());
            System.err.println(" -> Please verify that MySQL Server is running on " + host + ":" + port);
            System.err.println(" -> Verify credentials in 'db.properties' or DB_USER / DB_PASS environment variables.");
            System.err.println(" -> Ensure database '" + dbName + "' exists or run database/schema.sql.");
            System.err.println("================================================================================");
            throw e;
        }
    }

    /**
     * Initializes database schema and ensures all 5 tables and required seed records exist.
     */
    public static synchronized void init() throws SQLException {
        if (initialized) return;

        // Try connecting to MySQL server to ensure database exists
        String serverUrl = String.format("jdbc:mysql://%s:%d/?serverTimezone=UTC&allowPublicKeyRetrieval=true&useSSL=false", host, port);
        try (Connection rootConn = DriverManager.getConnection(serverUrl, user, pass);
             Statement st = rootConn.createStatement()) {
            st.executeUpdate("CREATE DATABASE IF NOT EXISTS " + dbName + " CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;");
        } catch (SQLException ex) {
            // Could fail if user lacks CREATE DATABASE privilege, continue to connect to db directly
        }

        try (Connection c = get(); Statement st = c.createStatement()) {
            // Table 1: users
            st.executeUpdate("""
                CREATE TABLE IF NOT EXISTS users (
                    user_id INT AUTO_INCREMENT PRIMARY KEY,
                    username VARCHAR(64) NOT NULL UNIQUE,
                    password_hash VARCHAR(128) NOT NULL,
                    password_salt VARCHAR(64) NOT NULL,
                    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                    is_active BOOLEAN NOT NULL DEFAULT TRUE,
                    INDEX idx_user_username (username)
                ) ENGINE=InnoDB;
            """);

            // Table 2: sessions
            st.executeUpdate("""
                CREATE TABLE IF NOT EXISTS sessions (
                    session_id VARCHAR(128) PRIMARY KEY,
                    user_id INT NOT NULL,
                    ip_address VARCHAR(45) NOT NULL,
                    location VARCHAR(128) DEFAULT 'Unknown',
                    browser VARCHAR(64) DEFAULT 'Unknown',
                    operating_system VARCHAR(32) DEFAULT 'Unknown',
                    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                    last_activity DATETIME DEFAULT CURRENT_TIMESTAMP,
                    expires_at DATETIME NOT NULL,
                    is_active BOOLEAN NOT NULL DEFAULT TRUE,
                    revoked_at DATETIME NULL,
                    INDEX idx_sessions_user (user_id),
                    INDEX idx_sessions_status (is_active),
                    CONSTRAINT fk_sessions_user FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE CASCADE
                ) ENGINE=InnoDB;
            """);

            // Table 3: audit_log
            st.executeUpdate("""
                CREATE TABLE IF NOT EXISTS audit_log (
                    audit_id BIGINT AUTO_INCREMENT PRIMARY KEY,
                    event_timestamp DATETIME(3) DEFAULT CURRENT_TIMESTAMP(3),
                    event_type VARCHAR(64) NOT NULL,
                    username VARCHAR(64) NULL,
                    user_id INT NULL,
                    session_reference VARCHAR(128) NULL,
                    source_ip VARCHAR(45) NULL,
                    source_location VARCHAR(128) NULL,
                    browser VARCHAR(64) NULL,
                    operating_system VARCHAR(32) NULL,
                    risk_score INT NULL,
                    decision VARCHAR(32) NULL,
                    reason VARCHAR(255) NULL,
                    details TEXT NULL,
                    INDEX idx_audit_event (event_type),
                    INDEX idx_audit_timestamp (event_timestamp),
                    INDEX idx_audit_session (session_reference)
                ) ENGINE=InnoDB;
            """);

            // Table 4: honey_tokens
            st.executeUpdate("""
                CREATE TABLE IF NOT EXISTS honey_tokens (
                    honey_token_id INT AUTO_INCREMENT PRIMARY KEY,
                    token_hash VARCHAR(128) NOT NULL UNIQUE,
                    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                    is_triggered BOOLEAN NOT NULL DEFAULT FALSE,
                    triggered_at DATETIME NULL,
                    attempt_count INT NOT NULL DEFAULT 0,
                    INDEX idx_honey_token (token_hash)
                ) ENGINE=InnoDB;
            """);

            // Table 5: hijack_attempts
            st.executeUpdate("""
                CREATE TABLE IF NOT EXISTS hijack_attempts (
                    attempt_id BIGINT AUTO_INCREMENT PRIMARY KEY,
                    event_timestamp DATETIME(3) DEFAULT CURRENT_TIMESTAMP(3),
                    target_session_reference VARCHAR(128) NULL,
                    submitted_token_hash VARCHAR(128) NOT NULL,
                    attacker_ip VARCHAR(45) NOT NULL,
                    attacker_location VARCHAR(128) NOT NULL,
                    attacker_browser VARCHAR(64) NOT NULL,
                    risk_score INT NOT NULL,
                    attack_type VARCHAR(64) NOT NULL,
                    detection_reason VARCHAR(255) NOT NULL,
                    decision VARCHAR(32) NOT NULL,
                    INDEX idx_hijack_token (submitted_token_hash),
                    INDEX idx_hijack_time (event_timestamp)
                ) ENGINE=InnoDB;
            """);
        }

        // Seed demo accounts if table is empty
        seedDemoUsers();

        // Ensure exactly 30 honey tokens exist in MySQL
        seedHoneyTokens(30);

        initialized = true;
    }

    private static void seedDemoUsers() throws SQLException {
        try (Connection c = get()) {
            boolean empty = true;
            try (Statement st = c.createStatement();
                 ResultSet rs = st.executeQuery("SELECT 1 FROM users LIMIT 1")) {
                if (rs.next()) empty = false;
            }
            if (empty) {
                // Seed 3 standard accounts with salted SHA-256 hashes
                // 1. priya   / CyberGuard#2026
                // 2. admin   / AdminPass#2026
                // 3. analyst / Security@2026
                insertUserWithSalt(c, "priya", "CyberGuard#2026", "a1b2c3d4e5f60718293a4b5c6d7e8f90");
                insertUserWithSalt(c, "admin", "AdminPass#2026", "f0e1d2c3b4a5968778695a4b3c2d1e0f");
                insertUserWithSalt(c, "analyst", "Security@2026", "11223344556677889900aabbccddeeff");
            }
        }
    }

    private static void insertUserWithSalt(Connection c, String username, String password, String salt) throws SQLException {
        String hash = TokenUtil.hashPassword(password, salt);
        String sql = "INSERT IGNORE INTO users (username, password_hash, password_salt, is_active) VALUES (?, ?, ?, TRUE)";
        try (PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, username);
            ps.setString(2, hash);
            ps.setString(3, salt);
            ps.executeUpdate();
        }
    }

    /**
     * Ensures exactly targetCount honey tokens exist in MySQL honey_tokens table without duplicates.
     */
    public static List<String> seedHoneyTokens(int targetCount) throws SQLException {
        List<String> list = new ArrayList<>();
        try (Connection c = get()) {
            try (Statement st = c.createStatement();
                 ResultSet rs = st.executeQuery("SELECT token_hash FROM honey_tokens ORDER BY honey_token_id ASC")) {
                while (rs.next()) {
                    list.add(rs.getString(1));
                }
            }

            int needed = targetCount - list.size();
            if (needed > 0) {
                String[] newDecoys = TokenUtil.decoys(needed);
                String sql = "INSERT IGNORE INTO honey_tokens (token_hash, is_triggered, attempt_count) VALUES (?, FALSE, 0)";
                try (PreparedStatement ps = c.prepareStatement(sql)) {
                    for (String token : newDecoys) {
                        ps.setString(1, token);
                        ps.addBatch();
                        list.add(token);
                    }
                    ps.executeBatch();
                }
            }
        }
        HoneyToken.load(list);
        return list;
    }

    public static List<Map<String, Object>> getAllHoneyTokensDetails() throws SQLException {
        List<Map<String, Object>> out = new ArrayList<>();
        String sql = "SELECT honey_token_id, token_hash, is_triggered, triggered_at, attempt_count, created_at FROM honey_tokens ORDER BY honey_token_id ASC";
        try (Connection c = get();
             Statement st = c.createStatement();
             ResultSet rs = st.executeQuery(sql)) {
            while (rs.next()) {
                Map<String, Object> m = new LinkedHashMap<>();
                m.put("id", rs.getInt("honey_token_id"));
                m.put("token", rs.getString("token_hash"));
                m.put("isTriggered", rs.getBoolean("is_triggered"));
                Timestamp ts = rs.getTimestamp("triggered_at");
                m.put("triggeredAt", ts != null ? ISO_FMT.format(ts.toInstant()) : null);
                m.put("attemptCount", rs.getInt("attempt_count"));
                Timestamp cr = rs.getTimestamp("created_at");
                m.put("createdAt", cr != null ? ISO_FMT.format(cr.toInstant()) : null);
                out.add(m);
            }
        }
        return out;
    }

    public static User findUserByUsername(String username) throws SQLException {
        if (username == null || username.isBlank()) return null;
        String sql = "SELECT user_id, username, password_hash, password_salt, is_active FROM users WHERE username = ? LIMIT 1";
        try (Connection c = get(); PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, username.trim());
            try (ResultSet rs = ps.executeQuery()) {
                if (rs.next()) {
                    return new User(
                            rs.getInt("user_id"),
                            rs.getString("username"),
                            rs.getString("password_hash"),
                            rs.getString("password_salt"),
                            rs.getBoolean("is_active")
                    );
                }
            }
        }
        return null;
    }

    public static User authenticateUser(String username, String candidatePassword) throws SQLException {
        User u = findUserByUsername(username);
        if (u != null && u.isActive() && u.isPasswordValid(candidatePassword)) {
            return u;
        }
        return null;
    }

    public static void insertSession(String token, int userId, String ip, String userAgent,
                                      String browser, String os, String location,
                                      Instant expiresAt) throws SQLException {
        String sql = """
            INSERT INTO sessions (session_id, user_id, ip_address, location, browser, operating_system, expires_at, is_active)
            VALUES (?, ?, ?, ?, ?, ?, ?, TRUE)
        """;
        try (Connection c = get(); PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, token);
            ps.setInt(2, userId);
            ps.setString(3, ip);
            ps.setString(4, location != null ? location : "Unknown");
            ps.setString(5, browser != null ? browser : "Unknown");
            ps.setString(6, os != null ? os : "Unknown");
            ps.setTimestamp(7, Timestamp.from(expiresAt != null ? expiresAt : Instant.now().plusSeconds(1800)));
            ps.executeUpdate();
        }
    }

    public static Map<String, Object> findSession(String token) throws SQLException {
        if (token == null || token.isBlank()) return null;
        String sql = """
            SELECT s.session_id, s.user_id, u.username, s.ip_address, s.location, s.browser,
                   s.operating_system, s.created_at, s.last_activity, s.expires_at, s.is_active, s.revoked_at
            FROM sessions s
            JOIN users u ON s.user_id = u.user_id
            WHERE s.session_id = ? LIMIT 1
        """;
        try (Connection c = get(); PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, token.trim());
            try (ResultSet rs = ps.executeQuery()) {
                if (rs.next()) {
                    Map<String, Object> map = new LinkedHashMap<>();
                    map.put("sessionId", rs.getString("session_id"));
                    map.put("userId", rs.getInt("user_id"));
                    map.put("username", rs.getString("username"));
                    map.put("ip", rs.getString("ip_address"));
                    map.put("location", rs.getString("location"));
                    map.put("browser", rs.getString("browser"));
                    map.put("os", rs.getString("operating_system"));
                    map.put("createdAt", ISO_FMT.format(rs.getTimestamp("created_at").toInstant()));
                    map.put("lastActivity", ISO_FMT.format(rs.getTimestamp("last_activity").toInstant()));
                    map.put("expiresAt", ISO_FMT.format(rs.getTimestamp("expires_at").toInstant()));
                    map.put("isActive", rs.getBoolean("is_active"));
                    Timestamp rev = rs.getTimestamp("revoked_at");
                    map.put("revokedAt", rev != null ? ISO_FMT.format(rev.toInstant()) : null);
                    return map;
                }
            }
        }
        return null;
    }

    public static void touchSession(String token) throws SQLException {
        String sql = "UPDATE sessions SET last_activity = NOW() WHERE session_id = ? AND is_active = TRUE";
        try (Connection c = get(); PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, token);
            ps.executeUpdate();
        }
    }

    public static void terminateSession(String token) throws SQLException {
        String sql = "UPDATE sessions SET is_active = FALSE, revoked_at = NOW() WHERE session_id = ?";
        try (Connection c = get(); PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, token);
            ps.executeUpdate();
        }
    }

    public static boolean isHoneyToken(String token) throws SQLException {
        if (token == null || token.isBlank()) return false;
        String sql = "SELECT 1 FROM honey_tokens WHERE token_hash = ? LIMIT 1";
        try (Connection c = get(); PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, token.trim());
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next();
            }
        }
    }

    public static void markHoneyUsed(String token) throws SQLException {
        String sql = "UPDATE honey_tokens SET is_triggered = TRUE, triggered_at = NOW(), attempt_count = attempt_count + 1 WHERE token_hash = ?";
        try (Connection c = get(); PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, token.trim());
            ps.executeUpdate();
        }
    }

    public static void insertAudit(String level, String eventType, String username, Integer userId,
                                   String sessionToken, String ip, String location, String browser,
                                   String os, Integer score, String decision, String reason, String details)
            throws SQLException {
        String sql = """
            INSERT INTO audit_log (event_type, username, user_id, session_reference, source_ip,
                                   source_location, browser, operating_system, risk_score, decision, reason, details)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """;
        try (Connection c = get(); PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, eventType);
            ps.setString(2, username);
            if (userId != null) ps.setInt(3, userId); else ps.setNull(3, Types.INTEGER);
            ps.setString(4, sessionToken);
            ps.setString(5, ip);
            ps.setString(6, location);
            ps.setString(7, browser);
            ps.setString(8, os);
            if (score != null) ps.setInt(9, score); else ps.setNull(9, Types.INTEGER);
            ps.setString(10, decision);
            ps.setString(11, reason);
            ps.setString(12, details);
            ps.executeUpdate();
        }
    }

    public static void insertHijackAttempt(String targetToken, String submittedToken, String attackerIp,
                                           String attackerLocation, String attackerBrowser, int riskScore,
                                           String attackType, String detectionReason, String decision)
            throws SQLException {
        String sql = """
            INSERT INTO hijack_attempts (target_session_reference, submitted_token_hash, attacker_ip,
                                         attacker_location, attacker_browser, risk_score, attack_type,
                                         detection_reason, decision)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """;
        try (Connection c = get(); PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, targetToken);
            ps.setString(2, submittedToken);
            ps.setString(3, attackerIp);
            ps.setString(4, attackerLocation);
            ps.setString(5, attackerBrowser);
            ps.setInt(6, riskScore);
            ps.setString(7, attackType);
            ps.setString(8, detectionReason);
            ps.setString(9, decision);
            ps.executeUpdate();
        }
    }

    public static List<Map<String, Object>> getRecentAuditLogs(int limit) throws SQLException {
        List<Map<String, Object>> list = new ArrayList<>();
        String sql = """
            SELECT audit_id, event_timestamp, event_type, username, session_reference, source_ip,
                   source_location, browser, operating_system, risk_score, decision, reason, details
            FROM audit_log ORDER BY audit_id DESC LIMIT ?
        """;
        try (Connection c = get(); PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setInt(1, limit);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    Map<String, Object> m = new LinkedHashMap<>();
                    m.put("id", rs.getLong("audit_id"));
                    Timestamp ts = rs.getTimestamp("event_timestamp");
                    m.put("timestamp", ts != null ? ISO_FMT.format(ts.toInstant()) : "");
                    m.put("eventType", rs.getString("event_type"));
                    m.put("username", rs.getString("username"));
                    m.put("sessionRef", rs.getString("session_reference"));
                    m.put("ip", rs.getString("source_ip"));
                    m.put("location", rs.getString("source_location"));
                    m.put("browser", rs.getString("browser"));
                    m.put("os", rs.getString("operating_system"));
                    int sc = rs.getInt("risk_score");
                    m.put("riskScore", rs.wasNull() ? null : sc);
                    m.put("decision", rs.getString("decision"));
                    m.put("reason", rs.getString("reason"));
                    m.put("details", rs.getString("details"));
                    list.add(m);
                }
            }
        }
        return list;
    }

    public static List<Map<String, Object>> getRecentHijackAttempts(int limit) throws SQLException {
        List<Map<String, Object>> list = new ArrayList<>();
        String sql = """
            SELECT attempt_id, event_timestamp, target_session_reference, submitted_token_hash,
                   attacker_ip, attacker_location, attacker_browser, risk_score, attack_type,
                   detection_reason, decision
            FROM hijack_attempts ORDER BY attempt_id DESC LIMIT ?
        """;
        try (Connection c = get(); PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setInt(1, limit);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    Map<String, Object> m = new LinkedHashMap<>();
                    m.put("id", rs.getLong("attempt_id"));
                    Timestamp ts = rs.getTimestamp("event_timestamp");
                    m.put("timestamp", ts != null ? ISO_FMT.format(ts.toInstant()) : "");
                    m.put("targetToken", rs.getString("target_session_reference"));
                    m.put("submittedToken", rs.getString("submitted_token_hash"));
                    m.put("attackerIp", rs.getString("attacker_ip"));
                    m.put("attackerLocation", rs.getString("attacker_location"));
                    m.put("attackerBrowser", rs.getString("attacker_browser"));
                    m.put("riskScore", rs.getInt("risk_score"));
                    m.put("attackType", rs.getString("attack_type"));
                    m.put("reason", rs.getString("detection_reason"));
                    m.put("decision", rs.getString("decision"));
                    list.add(m);
                }
            }
        }
        return list;
    }

    /**
     * Diagnostic helper: tests connection and reports status.
     */
    public static boolean testConnection() {
        try (Connection c = get()) {
            return c != null && !c.isClosed();
        } catch (Exception e) {
            return false;
        }
    }
}