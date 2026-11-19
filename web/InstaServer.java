package web;

import com.sun.net.httpserver.*;
import db.Db;
import engine.RiskEngine;
import logging.DbAuditLogger;
import model.*;
import util.BrowserDetector;
import util.CountryDb;
import util.GeoLocator;

import java.io.*;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.sql.SQLException;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.*;
import java.util.concurrent.*;

/**
 * Main Web Server for the Session Hijacking Detection and Prevention System.
 * Serves User Console (/) and Attacker Simulation Console (/attacker).
 * Handles authentication, session tracking, risk engine evaluation, and audit logging.
 */
public class InstaServer {

    static final Map<String, Session> LIVE = new ConcurrentHashMap<>();
    static final RiskEngine ENGINE = new RiskEngine();
    static final DbAuditLogger AUDIT = new DbAuditLogger();
    private static final DateTimeFormatter ISO_FMT = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss")
            .withZone(ZoneId.systemDefault());

    interface ExHandler { void handle(HttpExchange ex) throws Exception; }

    public static void main(String[] args) {
        System.out.println("================================================================================");
        System.out.println("  CYBERGUARD: SESSION HIJACKING DETECTION & PREVENTION SYSTEM (JAVA + MYSQL)");
        System.out.println("================================================================================");

        // 1. Initialize MySQL Database & 5 Tables
        try {
            System.out.println("[*] Connecting to MySQL database...");
            Db.init();
            List<String> honey = Db.seedHoneyTokens(30);
            HoneyToken.load(honey);
            System.out.println("[+] MySQL initialized successfully.");
            System.out.println("[+] Tables verified: users, sessions, audit_log, honey_tokens, hijack_attempts.");
            System.out.println("[+] Honey tokens loaded into active vault: " + honey.size() + " decoy traps.");

            AUDIT.write(new DbAuditLogger.Entry(
                    "INFO", "SERVER_STARTUP", "system", null, null,
                    "127.0.0.1", "Localhost", "ServerEngine", "Java " + System.getProperty("java.version"),
                    0, "ALLOW", "Server started successfully with 30 honey tokens", "Port initialization"
            ));
        } catch (SQLException e) {
            System.err.println("\n[!] CRITICAL STARTUP ERROR: Could not connect to MySQL server!");
            System.err.println("    Error details: " + e.getMessage());
            System.err.println("\n--- TROUBLESHOOTING STEPS FOR WINDOWS ---");
            System.err.println("1. Ensure MySQL Server service is running (e.g. run 'Get-Service *mysql*' in PowerShell).");
            System.err.println("2. Check credentials in 'db.properties' (set db.user and db.password).");
            System.err.println("3. Ensure the database 'session_hijack_db' exists (run 'database/schema.sql').");
            System.err.println("-----------------------------------------\n");
            // Server still starts to allow evaluator to see connection warning on UI
        }

        // 2. Start HTTP Server
        int port = 8080;
        if (args.length > 0) {
            try { port = Integer.parseInt(args[0]); } catch (Exception ignored) {}
        } else if (System.getenv("PORT") != null) {
            try { port = Integer.parseInt(System.getenv("PORT")); } catch (Exception ignored) {}
        }

        try {
            HttpServer server = HttpServer.create(new InetSocketAddress(port), 0);

            // Web Pages
            server.createContext("/", safe(InstaServer::serveVictim));
            server.createContext("/index.html", safe(InstaServer::serveVictim));
            server.createContext("/attacker", safe(InstaServer::serveAttacker));
            server.createContext("/attacker.html", safe(InstaServer::serveAttacker));

            // REST API Endpoints
            server.createContext("/api/login", safe(InstaServer::handleLogin));
            server.createContext("/login", safe(InstaServer::handleLogin)); // backward compatibility
            server.createContext("/api/session", safe(InstaServer::handleSessionDetails));
            server.createContext("/api/logout", safe(InstaServer::handleLogout));
            server.createContext("/logout", safe(InstaServer::handleLogout));
            server.createContext("/api/attack", safe(InstaServer::handleAttack));
            server.createContext("/api/countries", safe(InstaServer::handleCountries));
            server.createContext("/api/honey-tokens", safe(InstaServer::handleHoneyTokens));
            server.createContext("/api/audit", safe(InstaServer::handleAuditLogs));
            server.createContext("/api/hijack-attempts", safe(InstaServer::handleHijackAttempts));
            server.createContext("/api/status", safe(InstaServer::handleStatus));

            server.setExecutor(Executors.newCachedThreadPool());
            server.start();

            System.out.println("[+] HTTP Web Server running at:");
            System.out.println("    -> User Portal:        http://localhost:" + port + "/");
            System.out.println("    -> Attacker Simulator: http://localhost:" + port + "/attacker");
            System.out.println("================================================================================\n");
        } catch (IOException e) {
            System.err.println("[!] Failed to start HTTP server on port " + port + ": " + e.getMessage());
        }
    }

    // =========================================================================
    // STATIC HTML PAGE HANDLERS
    // =========================================================================
    static void serveVictim(HttpExchange ex) throws Exception {
        String p = ex.getRequestURI().getPath();
        if (!p.equals("/") && !p.equals("/index.html")) {
            ex.sendResponseHeaders(404, -1);
            return;
        }
        serveFile(ex, "web/index.html", "text/html; charset=utf-8");
    }

    static void serveAttacker(HttpExchange ex) throws Exception {
        serveFile(ex, "web/attacker.html", "text/html; charset=utf-8");
    }

    // =========================================================================
    // AUTHENTICATION & SESSION HANDLERS
    // =========================================================================
    static void handleLogin(HttpExchange ex) throws Exception {
        if (!"POST".equalsIgnoreCase(ex.getRequestMethod())) {
            sendJson(ex, 405, "{\"ok\":false,\"message\":\"Method not allowed\"}");
            return;
        }

        Map<String, String> form = parseBody(readBody(ex));
        String username = form.getOrDefault("username", "").trim();
        String password = form.getOrDefault("password", "");
        String place = form.getOrDefault("place", "").trim();
        double lat = parseDouble(form.get("lat"));
        double lon = parseDouble(form.get("lon"));
        String clientIp = clientIp(ex);
        String ua = header(ex, "User-Agent");
        boolean brave = "true".equalsIgnoreCase(form.get("brave"));
        BrowserDetector.Info bi = BrowserDetector.detect(ua, brave);

        // Fallback geolocation if client did not supply
        if (place.isEmpty() || "Unknown location".equalsIgnoreCase(place) || "Unknown".equalsIgnoreCase(place)) {
            place = GeoLocator.locationName(clientIp);
            double[] coords = GeoLocator.locate(clientIp);
            lat = coords[0];
            lon = coords[1];
        }

        if (username.isEmpty() || password.isEmpty()) {
            sendJson(ex, 400, "{\"ok\":false,\"message\":\"Username and password are required\"}");
            return;
        }

        // Validate credentials against MySQL database (Salted SHA-256)
        User user = null;
        try {
            user = Db.authenticateUser(username, password);
        } catch (SQLException e) {
            System.err.println("[DB ERROR during login]: " + e.getMessage());
        }

        if (user == null) {
            // Record failed login event
            AUDIT.write(new DbAuditLogger.Entry(
                    "WARN", "LOGIN_FAILED", username, null, null,
                    clientIp, place, bi.label(), bi.os(),
                    60, "ACCESS_DENIED", "Invalid credentials provided for user: " + username,
                    "Failed login attempt from IP: " + clientIp
            ));
            sendJson(ex, 401, "{\"ok\":false,\"message\":\"Invalid username or password. Please use demo credentials.\"}");
            return;
        }

        // Authentication succeeded: create cryptographically secure session
        Session session = new Session.Builder()
                .user(user)
                .ip(clientIp)
                .agent(ua)
                .browser(bi.label())
                .os(bi.os())
                .location(place)
                .geo(new double[]{lat, lon})
                .build();

        LIVE.put(session.getToken(), session);

        // Persist session to MySQL
        try {
            Db.insertSession(session.getToken(), user.getUserId(), clientIp, ua, bi.label(), bi.os(), place, session.getExpiresAt());
        } catch (SQLException e) {
            System.err.println("[DB ERROR inserting session]: " + e.getMessage());
        }

        // Set HttpOnly Cookie
        setCookie(ex, "SESSIONID", session.getToken(), (int) Session.TIMEOUT_SECS, true);

        // Audit log success
        AUDIT.write(new DbAuditLogger.Entry(
                "INFO", "LOGIN_SUCCESS", user.getUsername(), user.getUserId(), session.getToken(),
                clientIp, place, bi.label(), bi.os(),
                0, "ALLOW", "User logged in successfully",
                "Legitimate session established. Session ID: " + session.getToken()
        ));

        // Return session metadata
        String json = String.format(Locale.US,
                "{\"ok\":true,\"message\":\"Successfully logged in\",\"sessionId\":\"%s\",\"username\":\"%s\",\"userId\":%d,\"ip\":\"%s\",\"location\":\"%s\",\"browser\":\"%s\",\"os\":\"%s\",\"createdAt\":\"%s\",\"expiresAt\":\"%s\"}",
                escapeJson(session.getToken()),
                escapeJson(user.getUsername()),
                user.getUserId(),
                escapeJson(clientIp),
                escapeJson(place),
                escapeJson(bi.label()),
                escapeJson(bi.os()),
                escapeJson(session.getCreatedAtFormatted()),
                escapeJson(session.getExpiresAtFormatted())
        );
        sendJson(ex, 200, json);
    }

    static void handleSessionDetails(HttpExchange ex) throws Exception {
        if (!"GET".equalsIgnoreCase(ex.getRequestMethod())) {
            sendJson(ex, 405, "{\"ok\":false,\"message\":\"Method not allowed\"}");
            return;
        }

        String token = resolveSessionToken(ex);
        if (token == null || token.isBlank()) {
            sendJson(ex, 401, "{\"ok\":false,\"message\":\"No active session found\"}");
            return;
        }

        Session s = LIVE.get(token);
        if (s != null && s.isActive() && !s.expired(Instant.now())) {
            s.touch();
            try { Db.touchSession(token); } catch (Exception ignored) {}

            String json = String.format(Locale.US,
                    "{\"ok\":true,\"sessionId\":\"%s\",\"username\":\"%s\",\"ip\":\"%s\",\"location\":\"%s\",\"browser\":\"%s\",\"os\":\"%s\",\"createdAt\":\"%s\",\"expiresAt\":\"%s\",\"isActive\":true}",
                    escapeJson(s.getToken()),
                    escapeJson(s.getUser().getUsername()),
                    escapeJson(s.getIp()),
                    escapeJson(s.getLocation()),
                    escapeJson(s.getBrowser()),
                    escapeJson(s.getOs()),
                    escapeJson(s.getCreatedAtFormatted()),
                    escapeJson(s.getExpiresAtFormatted())
            );
            sendJson(ex, 200, json);
            return;
        }

        // Check in MySQL if memory entry was evicted
        try {
            Map<String, Object> dbSession = Db.findSession(token);
            if (dbSession != null && Boolean.TRUE.equals(dbSession.get("isActive"))) {
                String json = String.format(Locale.US,
                        "{\"ok\":true,\"sessionId\":\"%s\",\"username\":\"%s\",\"ip\":\"%s\",\"location\":\"%s\",\"browser\":\"%s\",\"os\":\"%s\",\"createdAt\":\"%s\",\"expiresAt\":\"%s\",\"isActive\":true}",
                        escapeJson((String) dbSession.get("sessionId")),
                        escapeJson((String) dbSession.get("username")),
                        escapeJson((String) dbSession.get("ip")),
                        escapeJson((String) dbSession.get("location")),
                        escapeJson((String) dbSession.get("browser")),
                        escapeJson((String) dbSession.get("os")),
                        escapeJson((String) dbSession.get("createdAt")),
                        escapeJson((String) dbSession.get("expiresAt"))
                );
                sendJson(ex, 200, json);
                return;
            }
        } catch (Exception ignored) {}

        sendJson(ex, 401, "{\"ok\":false,\"message\":\"Session has expired or was revoked\"}");
    }

    static void handleLogout(HttpExchange ex) throws Exception {
        if (!"POST".equalsIgnoreCase(ex.getRequestMethod())) {
            sendJson(ex, 405, "{\"ok\":false,\"message\":\"Method not allowed\"}");
            return;
        }

        String token = resolveSessionToken(ex);
        if (token != null && !token.isBlank()) {
            Session s = LIVE.remove(token);
            if (s != null) {
                s.close();
                AUDIT.write(new DbAuditLogger.Entry(
                        "INFO", "LOGOUT", s.getUser().getUsername(), s.getUser().getUserId(), token,
                        s.getIp(), s.getLocation(), s.getBrowser(), s.getOs(),
                        0, "ALLOW", "User logged out gracefully", "Session closed and invalidated"
                ));
            }
            try { Db.terminateSession(token); } catch (Exception ignored) {}
        }

        // Clear Cookie
        setCookie(ex, "SESSIONID", "", 0, true);
        sendJson(ex, 200, "{\"ok\":true,\"message\":\"Logged out successfully\"}");
    }

    // =========================================================================
    // ATTACKER SIMULATION ENDPOINT (/api/attack)
    // =========================================================================
    static void handleAttack(HttpExchange ex) throws Exception {
        if (!"POST".equalsIgnoreCase(ex.getRequestMethod())) {
            sendJson(ex, 405, "{\"ok\":false,\"message\":\"Method not allowed\"}");
            return;
        }

        Map<String, String> form = parseBody(readBody(ex));
        String attackerName = form.getOrDefault("attacker_name", "Ivan (Simulated Attacker)").trim();
        if (attackerName.isEmpty()) attackerName = "Ivan (Simulated Attacker)";

        String countryName = form.getOrDefault("country", "Russia").trim();
        CountryDb.Country country = CountryDb.byName(countryName);
        if (country == null) country = CountryDb.ALL.get(0); // Default to Russia/Moscow

        // Simulated attacker location & IP context
        String attackerLocation = country.city() + ", " + country.name() + " [SIMULATED]";
        String attackerIp = form.getOrDefault("attacker_ip", "").trim();
        if (attackerIp.isEmpty()) {
            attackerIp = country.sampleIp();
        }

        String token = form.getOrDefault("token", "").trim();
        String attackerUa = form.getOrDefault("attacker_ua", "").trim();
        if (attackerUa.isEmpty()) {
            // Default simulated attacker environment: Firefox 131 on Linux
            attackerUa = "Mozilla/5.0 (X11; Linux x86_64; rv:131.0) Gecko/20100101 Firefox/131.0";
        }
        BrowserDetector.Info attackerBi = BrowserDetector.detect(attackerUa, false);
        String attemptTimestamp = ISO_FMT.format(Instant.now());

        // ---------------------------------------------------------------------
        // TIER 1: Honey Token Decoy Verification (Simulation 2)
        // ---------------------------------------------------------------------
        boolean isHoney = HoneyToken.isDecoy(token);
        if (!isHoney) {
            try { isHoney = Db.isHoneyToken(token); } catch (Exception ignored) {}
        }

        if (isHoney) {
            try { Db.markHoneyUsed(token); } catch (Exception ignored) {}

            String reason = "Honey token decoy trap triggered! Unallocated canary token submitted by attacker.";
            AUDIT.write(new DbAuditLogger.Entry(
                    "ALERT", "HONEYPOT_TRIGGERED", attackerName, null, token,
                    attackerIp, attackerLocation, attackerBi.label(), attackerBi.os(),
                    100, "ACCESS_DENIED", reason,
                    "Simulation 2: Attacker " + attackerName + " submitted decoy token from " + attackerLocation
            ));

            try {
                Db.insertHijackAttempt(
                        null, token, attackerIp, attackerLocation,
                        attackerBi.label() + " on " + attackerBi.os(),
                        100, "HONEY_TOKEN", reason, "ACCESS_DENIED"
                );
            } catch (Exception ignored) {}

            String resJson = buildAttackResponse(
                    "ACCESS_DENIED", 100, reason, "HONEY_TOKEN",
                    attackerLocation, attackerIp, attemptTimestamp,
                    0.0, 0.0, List.of("Matched pre-seeded canary honey token in MySQL honey_tokens vault"),
                    false, "Honey token trap tripped. Immediate containment executed."
            );
            sendJson(ex, 200, resJson);
            return;
        }

        // ---------------------------------------------------------------------
        // TIER 2 & 3: Check Active Sessions vs Database Records
        // ---------------------------------------------------------------------
        Session stored = LIVE.get(token);

        if (stored == null) {
            // Check if token exists in MySQL sessions table
            Map<String, Object> dbSession = null;
            try { dbSession = Db.findSession(token); } catch (Exception ignored) {}

            if (dbSession == null) {
                // TIER 2: Random unissued token
                String reason = "Invalid session ID: Token was never issued by this authentication authority.";
                AUDIT.write(new DbAuditLogger.Entry(
                        "ALERT", "INVALID_SESSION_ATTEMPT", attackerName, null, token,
                        attackerIp, attackerLocation, attackerBi.label(), attackerBi.os(),
                        95, "ACCESS_DENIED", reason,
                        "Unknown token submitted by " + attackerName + " from " + attackerLocation
                ));

                try {
                    Db.insertHijackAttempt(
                            null, token, attackerIp, attackerLocation,
                            attackerBi.label() + " on " + attackerBi.os(),
                            95, "INVALID_TOKEN", reason, "ACCESS_DENIED"
                    );
                } catch (Exception ignored) {}

                String resJson = buildAttackResponse(
                        "ACCESS_DENIED", 95, reason, "INVALID_TOKEN",
                        attackerLocation, attackerIp, attemptTimestamp,
                        0.0, 0.0, List.of("Session token does not exist in active pool or database"),
                        false, "Access denied. Token rejected."
                );
                sendJson(ex, 200, resJson);
                return;
            } else {
                // TIER 3: Token was found in DB but is inactive/revoked/expired
                String reason = "Session has already been revoked or expired. Replay rejected.";
                AUDIT.write(new DbAuditLogger.Entry(
                        "ALERT", "EXPIRED_SESSION_REPLAY", (String) dbSession.get("username"), (Integer) dbSession.get("userId"), token,
                        attackerIp, attackerLocation, attackerBi.label(), attackerBi.os(),
                        85, "ACCESS_DENIED", reason,
                        "Replay of revoked/expired session by " + attackerName + " from " + attackerLocation
                ));

                try {
                    Db.insertHijackAttempt(
                            token, token, attackerIp, attackerLocation,
                            attackerBi.label() + " on " + attackerBi.os(),
                            85, "EXPIRED_SESSION", reason, "ACCESS_DENIED"
                    );
                } catch (Exception ignored) {}

                String resJson = buildAttackResponse(
                        "ACCESS_DENIED", 85, reason, "EXPIRED_SESSION",
                        attackerLocation, attackerIp, attemptTimestamp,
                        0.0, 0.0, List.of("Target session record marked as INACTIVE / REVOKED in database"),
                        false, "Access denied. Compromised session already neutralized."
                );
                sendJson(ex, 200, resJson);
                return;
            }
        }

        // ---------------------------------------------------------------------
        // TIER 4: Active Session Replay — Risk Engine Evaluation (Simulation 1)
        // ---------------------------------------------------------------------
        Session incoming = new Session.Builder()
                .user(stored.getUser())
                .token(token)
                .ip(attackerIp)
                .agent(attackerUa)
                .browser(attackerBi.label())
                .os(attackerBi.os())
                .location(attackerLocation)
                .geo(country.geo())
                .build();

        RiskEngine.Result eval = ENGINE.evaluateComprehensive(stored, incoming);
        String victimUser = stored.getUser().getUsername();
        boolean denied = eval.isDenied();

        String attackType = "TOKEN_REPLAY";
        if (eval.speedKmh() > RiskEngine.MAX_COMMERCIAL_FLIGHT_SPEED_KMH && eval.distanceKm() > 100) {
            attackType = "IMPOSSIBLE_TRAVEL";
        }

        // Revoke victim session if hijacked
        boolean victimRevoked = false;
        if (denied) {
            victimRevoked = true;
            LIVE.remove(token);
            stored.close();
            try { Db.terminateSession(token); } catch (Exception ignored) {}
        }

        // Record in audit_log and hijack_attempts in MySQL
        AUDIT.write(new DbAuditLogger.Entry(
                denied ? "ALERT" : "INFO",
                denied ? "HIJACK_ATTEMPT_DENIED" : "SESSION_REPLAY_ALLOWED",
                victimUser, stored.getUser().getUserId(), token,
                attackerIp, attackerLocation, attackerBi.label(), attackerBi.os(),
                eval.score(), eval.decision(), eval.primaryReason(),
                "Simulation 1: Replayed active session of " + victimUser + " from " + attackerLocation + " -> " + eval.decision()
        ));

        try {
            Db.insertHijackAttempt(
                    token, token, attackerIp, attackerLocation,
                    attackerBi.label() + " on " + attackerBi.os(),
                    eval.score(), attackType, eval.primaryReason(), eval.decision()
            );
        } catch (Exception ignored) {}

        String policyAction = victimRevoked
                ? "VICTIM SESSION REVOKED: Compromised session token invalidated in MySQL to protect user."
                : "No revocation required.";

        String resJson = buildAttackResponse(
                eval.decision(), eval.score(), eval.primaryReason(), attackType,
                attackerLocation, attackerIp, attemptTimestamp,
                eval.distanceKm(), eval.speedKmh(), eval.triggers(),
                victimRevoked, policyAction
        );
        sendJson(ex, 200, resJson);
    }

    // =========================================================================
    // REPORTING & DEMO DATA ENDPOINTS
    // =========================================================================
    static void handleCountries(HttpExchange ex) throws Exception {
        StringBuilder sb = new StringBuilder("{\"default\":\"Russia\",\"countries\":[");
        for (int i = 0; i < CountryDb.ALL.size(); i++) {
            CountryDb.Country c = CountryDb.ALL.get(i);
            if (i > 0) sb.append(',');
            sb.append(String.format("{\"name\":\"%s\",\"city\":\"%s\",\"ip\":\"%s\"}",
                    escapeJson(c.name()), escapeJson(c.city()), escapeJson(c.sampleIp())));
        }
        sb.append("]}");
        sendJson(ex, 200, sb.toString());
    }

    static void handleHoneyTokens(HttpExchange ex) throws Exception {
        List<Map<String, Object>> list;
        try {
            list = Db.getAllHoneyTokensDetails();
        } catch (SQLException e) {
            list = new ArrayList<>();
            for (String t : HoneyToken.all()) {
                Map<String, Object> m = new HashMap<>();
                m.put("id", list.size() + 1);
                m.put("token", t);
                m.put("isTriggered", false);
                m.put("attemptCount", 0);
                list.add(m);
            }
        }

        StringBuilder sb = new StringBuilder("{\"ok\":true,\"count\":" + list.size() + ",\"tokens\":[");
        for (int i = 0; i < list.size(); i++) {
            Map<String, Object> m = list.get(i);
            if (i > 0) sb.append(',');
            sb.append(String.format("{\"id\":%s,\"token\":\"%s\",\"isTriggered\":%s,\"attemptCount\":%s,\"triggeredAt\":%s}",
                    m.get("id"),
                    escapeJson(String.valueOf(m.get("token"))),
                    m.get("isTriggered"),
                    m.get("attemptCount"),
                    m.get("triggeredAt") != null ? "\"" + escapeJson(String.valueOf(m.get("triggeredAt"))) + "\"" : "null"
            ));
        }
        sb.append("]}");
        sendJson(ex, 200, sb.toString());
    }

    static void handleAuditLogs(HttpExchange ex) throws Exception {
        List<Map<String, Object>> logs = new ArrayList<>();
        try {
            logs = Db.getRecentAuditLogs(25);
        } catch (SQLException ignored) {}

        StringBuilder sb = new StringBuilder("{\"ok\":true,\"events\":[");
        for (int i = 0; i < logs.size(); i++) {
            Map<String, Object> m = logs.get(i);
            if (i > 0) sb.append(',');
            sb.append(String.format("{\"id\":%s,\"timestamp\":\"%s\",\"eventType\":\"%s\",\"username\":\"%s\",\"sessionRef\":\"%s\",\"ip\":\"%s\",\"location\":\"%s\",\"browser\":\"%s\",\"os\":\"%s\",\"riskScore\":%s,\"decision\":\"%s\",\"reason\":\"%s\"}",
                    m.get("id"),
                    escapeJson(String.valueOf(m.get("timestamp"))),
                    escapeJson(String.valueOf(m.get("eventType"))),
                    escapeJson(m.get("username") != null ? String.valueOf(m.get("username")) : "-"),
                    escapeJson(m.get("sessionRef") != null ? String.valueOf(m.get("sessionRef")) : "-"),
                    escapeJson(m.get("ip") != null ? String.valueOf(m.get("ip")) : "-"),
                    escapeJson(m.get("location") != null ? String.valueOf(m.get("location")) : "-"),
                    escapeJson(m.get("browser") != null ? String.valueOf(m.get("browser")) : "-"),
                    escapeJson(m.get("os") != null ? String.valueOf(m.get("os")) : "-"),
                    m.get("riskScore") != null ? m.get("riskScore") : "null",
                    escapeJson(String.valueOf(m.get("decision"))),
                    escapeJson(m.get("reason") != null ? String.valueOf(m.get("reason")) : "")
            ));
        }
        sb.append("]}");
        sendJson(ex, 200, sb.toString());
    }

    static void handleHijackAttempts(HttpExchange ex) throws Exception {
        List<Map<String, Object>> attempts = new ArrayList<>();
        try {
            attempts = Db.getRecentHijackAttempts(20);
        } catch (SQLException ignored) {}

        StringBuilder sb = new StringBuilder("{\"ok\":true,\"attempts\":[");
        for (int i = 0; i < attempts.size(); i++) {
            Map<String, Object> m = attempts.get(i);
            if (i > 0) sb.append(',');
            sb.append(String.format("{\"id\":%s,\"timestamp\":\"%s\",\"targetToken\":\"%s\",\"submittedToken\":\"%s\",\"attackerIp\":\"%s\",\"location\":\"%s\",\"riskScore\":%s,\"attackType\":\"%s\",\"reason\":\"%s\",\"decision\":\"%s\"}",
                    m.get("id"),
                    escapeJson(String.valueOf(m.get("timestamp"))),
                    escapeJson(m.get("targetToken") != null ? String.valueOf(m.get("targetToken")) : "-"),
                    escapeJson(String.valueOf(m.get("submittedToken"))),
                    escapeJson(String.valueOf(m.get("attackerIp"))),
                    escapeJson(String.valueOf(m.get("attackerLocation"))),
                    m.get("riskScore"),
                    escapeJson(String.valueOf(m.get("attackType"))),
                    escapeJson(String.valueOf(m.get("reason"))),
                    escapeJson(String.valueOf(m.get("decision")))
            ));
        }
        sb.append("]}");
        sendJson(ex, 200, sb.toString());
    }

    static void handleStatus(HttpExchange ex) throws Exception {
        boolean dbOk = Db.testConnection();
        String json = String.format("{\"ok\":true,\"databaseConnected\":%b,\"activeSessionsInMemory\":%d,\"honeyTokensConfigured\":%d}",
                dbOk, LIVE.size(), HoneyToken.count());
        sendJson(ex, 200, json);
    }

    // =========================================================================
    // PROTOCOL & HTTP HELPERS
    // =========================================================================
    private static String buildAttackResponse(
            String decision, int score, String reason, String attackType,
            String location, String ip, String timestamp, double distKm, double speedKmh,
            List<String> triggers, boolean revoked, String policyAction
    ) {
        StringBuilder sb = new StringBuilder("{");
        sb.append("\"ok\":true,");
        sb.append("\"decision\":\"").append(escapeJson(decision)).append("\",");
        sb.append("\"score\":").append(score).append(",");
        sb.append("\"reason\":\"").append(escapeJson(reason)).append("\",");
        sb.append("\"attackType\":\"").append(escapeJson(attackType)).append("\",");
        sb.append("\"location\":\"").append(escapeJson(location)).append("\",");
        sb.append("\"ip\":\"").append(escapeJson(ip)).append("\",");
        sb.append("\"timestamp\":\"").append(escapeJson(timestamp)).append("\",");
        sb.append(String.format(Locale.US, "\"distanceKm\":%.1f,", distKm));
        sb.append(String.format(Locale.US, "\"speedKmh\":%.1f,", speedKmh));
        sb.append("\"sessionRevoked\":").append(revoked).append(",");
        sb.append("\"policyAction\":\"").append(escapeJson(policyAction)).append("\",");
        sb.append("\"triggers\":[");
        if (triggers != null) {
            for (int i = 0; i < triggers.size(); i++) {
                if (i > 0) sb.append(',');
                sb.append("\"").append(escapeJson(triggers.get(i))).append("\"");
            }
        }
        sb.append("]}");
        return sb.toString();
    }

    private static String resolveSessionToken(HttpExchange ex) {
        // 1. From Cookie
        String cookieHeader = header(ex, "Cookie");
        if (!cookieHeader.isEmpty()) {
            for (String part : cookieHeader.split(";")) {
                String[] pair = part.trim().split("=", 2);
                if (pair.length == 2 && "SESSIONID".equalsIgnoreCase(pair[0].trim())) {
                    return pair[1].trim();
                }
            }
        }
        // 2. From Authorization header: Bearer <token>
        String authHeader = header(ex, "Authorization");
        if (authHeader.startsWith("Bearer ")) {
            return authHeader.substring(7).trim();
        }
        // 3. From URL query parameter: ?token=<token>
        String query = ex.getRequestURI().getQuery();
        if (query != null && query.contains("token=")) {
            for (String pair : query.split("&")) {
                String[] kv = pair.split("=", 2);
                if (kv.length == 2 && "token".equalsIgnoreCase(kv[0])) {
                    return URLDecoder.decode(kv[1], StandardCharsets.UTF_8);
                }
            }
        }
        return null;
    }

    static void setCookie(HttpExchange ex, String name, String value, int maxAge, boolean httpOnly) {
        StringBuilder sb = new StringBuilder();
        sb.append(name).append("=").append(value).append("; Path=/; SameSite=Lax");
        if (maxAge >= 0) sb.append("; Max-Age=").append(maxAge);
        if (httpOnly) sb.append("; HttpOnly");
        ex.getResponseHeaders().add("Set-Cookie", sb.toString());
    }

    static void serveFile(HttpExchange ex, String path, String contentType) throws IOException {
        Path p = Paths.get(path);
        if (!Files.exists(p)) {
            byte[] err = ("File not found: " + path).getBytes(StandardCharsets.UTF_8);
            ex.sendResponseHeaders(404, err.length);
            try (OutputStream os = ex.getResponseBody()) { os.write(err); }
            return;
        }
        byte[] body = Files.readAllBytes(p);
        ex.getResponseHeaders().set("Content-Type", contentType);
        ex.getResponseHeaders().set("Cache-Control", "no-cache, no-store, must-revalidate");
        ex.sendResponseHeaders(200, body.length);
        try (OutputStream os = ex.getResponseBody()) { os.write(body); }
    }

    static HttpHandler safe(ExHandler h) {
        return ex -> {
            try {
                h.handle(ex);
            } catch (Exception e) {
                System.err.println("[SERVER EXCEPTION]: " + e.getMessage());
                e.printStackTrace();
                try {
                    byte[] err = ("{\"ok\":false,\"message\":\"Internal server error: " + escapeJson(e.getMessage()) + "\"}")
                            .getBytes(StandardCharsets.UTF_8);
                    ex.getResponseHeaders().set("Content-Type", "application/json; charset=utf-8");
                    ex.sendResponseHeaders(500, err.length);
                    try (OutputStream os = ex.getResponseBody()) { os.write(err); }
                } catch (Exception ignored) {}
            }
        };
    }

    static String readBody(HttpExchange ex) throws IOException {
        return new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
    }

    static Map<String, String> parseBody(String body) {
        Map<String, String> m = new HashMap<>();
        if (body == null || body.isBlank()) return m;

        // Try JSON if starts with '{'
        String trimmed = body.trim();
        if (trimmed.startsWith("{") && trimmed.endsWith("}")) {
            // Simple robust key-value extraction for flat JSON
            String inner = trimmed.substring(1, trimmed.length() - 1);
            String[] pairs = inner.split(",(?=(?:[^\"]*\"[^\"]*\")*[^\"]*$)");
            for (String pair : pairs) {
                String[] kv = pair.split(":(?=(?:[^\"]*\"[^\"]*\")*[^\"]*$)");
                if (kv.length == 2) {
                    String k = unquote(kv[0].trim());
                    String v = unquote(kv[1].trim());
                    m.put(k, v);
                }
            }
            return m;
        }

        // URL-encoded form parsing
        for (String pair : body.split("&")) {
            if (pair.isBlank()) continue;
            String[] kv = pair.split("=", 2);
            String k = URLDecoder.decode(kv[0], StandardCharsets.UTF_8);
            String v = kv.length > 1 ? URLDecoder.decode(kv[1], StandardCharsets.UTF_8) : "";
            m.put(k, v);
        }
        return m;
    }

    private static String unquote(String s) {
        if (s.startsWith("\"") && s.endsWith("\"") && s.length() >= 2) {
            s = s.substring(1, s.length() - 1);
        }
        return s.replace("\\\"", "\"").replace("\\\\", "\\");
    }

    static double parseDouble(String s) {
        if (s == null) return 0.0;
        try { return Double.parseDouble(s); } catch (Exception e) { return 0.0; }
    }

    static String header(HttpExchange ex, String name) {
        List<String> list = ex.getRequestHeaders().get(name);
        return (list == null || list.isEmpty()) ? "" : list.get(0);
    }

    static String clientIp(HttpExchange ex) {
        String fwd = header(ex, "X-Forwarded-For");
        if (!fwd.isBlank()) return fwd.split(",")[0].trim();
        return ex.getRemoteAddress().getAddress().getHostAddress();
    }

    static void sendJson(HttpExchange ex, int code, String json) throws IOException {
        byte[] b = json.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().set("Content-Type", "application/json; charset=utf-8");
        ex.getResponseHeaders().set("Access-Control-Allow-Origin", "*");
        ex.sendResponseHeaders(code, b.length);
        try (OutputStream os = ex.getResponseBody()) { os.write(b); }
    }

    private static String escapeJson(String s) {
        if (s == null) return "";
        StringBuilder sb = new StringBuilder();
        for (char c : s.toCharArray()) {
            switch (c) {
                case '"' -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\b' -> sb.append("\\b");
                case '\f' -> sb.append("\\f");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> {
                    if (c < ' ') {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
                }
            }
        }
        return sb.toString();
    }
}