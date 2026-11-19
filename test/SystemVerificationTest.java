package test;

import engine.RiskEngine;
import model.*;
import util.BrowserDetector;
import util.GeoLocator;
import util.TokenUtil;

import java.io.File;
import java.nio.file.Files;
import java.time.Instant;
import java.util.List;

/**
 * Automated System Verification Test Suite.
 * Validates cryptographic security, domain OOP models, RiskEngine heuristic rules,
 * Moscow attack simulation, honey token traps, and SQL schema integrity.
 */
public class SystemVerificationTest {

    private static int passed = 0;
    private static int failed = 0;

    public static void main(String[] args) {
        System.out.println("================================================================================");
        System.out.println("  STARTING AUTOMATED SYSTEM VERIFICATION TEST SUITE");
        System.out.println("================================================================================");

        testPasswordHashingAndSalts();
        testCryptographicTokenGeneration();
        testHoneyTokenVault();
        testGeoLocatorAndHaversineDistance();
        testBrowserDetectorUserAgent();
        testSessionOOPDomainModel();
        testRiskEngineLegitimateAccess();
        testSimulation1MoscowReplayAttack();
        testSimulation2HoneyTokenTrapTrigger();
        testUnknownAndExpiredTokens();
        testDatabaseSchemaAndQuerySyntax();
        testJdbcDriverAvailability();

        System.out.println("\n================================================================================");
        System.out.printf("  TEST RESULTS SUMMARY: %d PASSED, %d FAILED%n", passed, failed);
        System.out.println("================================================================================");

        if (failed > 0) {
            System.err.println("[!] Some verification tests failed. Please inspect logs.");
            System.exit(1);
        } else {
            System.out.println("[+] ALL SYSTEM VERIFICATION TESTS PASSED SUCCESSFULLY!");
        }
    }

    private static void check(String testName, boolean condition, String details) {
        if (condition) {
            System.out.printf("  [PASS] %s%n", testName);
            passed++;
        } else {
            System.err.printf("  [FAIL] %s - %s%n", testName, details);
            failed++;
        }
    }

    // 1. Password Hashing & Salts
    private static void testPasswordHashingAndSalts() {
        System.out.println("\n--- 1. Testing Password Hashing & Per-User Salts ---");
        String salt = TokenUtil.generateSalt();
        check("Salt generation (128-bit hex)", salt != null && salt.length() == 32, "Length was " + (salt != null ? salt.length() : 0));

        String rawPw = "CyberGuard#2026";
        String hash1 = TokenUtil.hashPassword(rawPw, salt);
        String hash2 = TokenUtil.hashPassword(rawPw, salt);
        check("Deterministic hashing with same salt", hash1.equals(hash2), "Hashes did not match");

        boolean validAuth = TokenUtil.verifyPassword(rawPw, salt, hash1);
        check("Constant-time password verification (valid)", validAuth, "Valid password rejected");

        boolean invalidAuth = TokenUtil.verifyPassword("WrongPassword#999", salt, hash1);
        check("Constant-time password rejection (invalid)", !invalidAuth, "Invalid password accepted");

        User priya = new User("priya", "CyberGuard#2026");
        check("User domain authentication", priya.isPasswordValid("CyberGuard#2026"), "User authentication failed");
        check("User rejection of wrong password", !priya.isPasswordValid("WrongPassword"), "Wrong password accepted");
    }

    // 2. Cryptographic Token Generation
    private static void testCryptographicTokenGeneration() {
        System.out.println("\n--- 2. Testing Cryptographic Token Generation ---");
        String t1 = TokenUtil.newToken();
        String t2 = TokenUtil.newToken();
        check("Token 1 length (64 hex characters / 256 bits)", t1.length() == 64, "Length: " + t1.length());
        check("Token uniqueness (t1 != t2)", !t1.equals(t2), "Generated duplicate tokens");
    }

    // 3. Honey Token Vault
    private static void testHoneyTokenVault() {
        System.out.println("\n--- 3. Testing Honey Token (Canary Trap) Vault ---");
        String[] decoys = TokenUtil.decoys(30);
        check("Generates exactly 30 decoys", decoys.length == 30, "Length: " + decoys.length);

        HoneyToken.load(List.of(decoys));
        check("HoneyToken vault loaded 30 decoys", HoneyToken.count() == 30, "Count: " + HoneyToken.count());

        String firstDecoy = decoys[0];
        check("Decoy recognized by HoneyToken.isDecoy()", HoneyToken.isDecoy(firstDecoy), "Decoy not recognized");
        check("Random string not recognized as decoy", !HoneyToken.isDecoy("random_token_12345"), "False positive on decoy check");

        User u = new User();
        HoneyToken ht = new HoneyToken(u);
        check("HoneyToken risk score is 100", ht.risk() == 100, "Risk: " + ht.risk());
    }

    // 4. GeoLocator & Haversine Distance
    private static void testGeoLocatorAndHaversineDistance() {
        System.out.println("\n--- 4. Testing GeoLocator & Haversine Distance ---");
        double[] chennai = GeoLocator.locate("49.37.12.8");
        double[] moscow = GeoLocator.locate("95.24.88.3");

        check("Chennai coordinates resolved", chennai[0] > 12.0 && chennai[1] > 79.0, "Coords: " + chennai[0] + ", " + chennai[1]);
        check("Moscow coordinates resolved", moscow[0] > 54.0 && moscow[1] > 36.0, "Coords: " + moscow[0] + ", " + moscow[1]);

        double distance = GeoLocator.haversineKm(chennai, moscow);
        // Real great-circle distance between Chennai and Moscow is ~5,985 km
        check("Chennai to Moscow distance calculation (~5,985 km)", distance > 5800 && distance < 6200, "Distance was: " + distance);
    }

    // 5. BrowserDetector User-Agent Parsing
    private static void testBrowserDetectorUserAgent() {
        System.out.println("\n--- 5. Testing BrowserDetector User-Agent Parser ---");
        String chromeWin = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36";
        BrowserDetector.Info info1 = BrowserDetector.detect(chromeWin, false);
        check("Detected Chrome on Windows", "Chrome".equals(info1.name()) && "Windows".equals(info1.os()), "Info: " + info1);

        String firefoxLinux = "Mozilla/5.0 (X11; Linux x86_64; rv:131.0) Gecko/20100101 Firefox/131.0";
        BrowserDetector.Info info2 = BrowserDetector.detect(firefoxLinux, false);
        check("Detected Firefox on Linux", "Firefox".equals(info2.name()) && "Linux".equals(info2.os()), "Info: " + info2);
    }

    // 6. Session OOP Domain Model
    private static void testSessionOOPDomainModel() {
        System.out.println("\n--- 6. Testing Session OOP Domain Model ---");
        User user = new User("priya", "CyberGuard#2026");
        Session s = new Session.Builder()
                .user(user)
                .ip("49.37.12.8")
                .agent("Chrome/130")
                .browser("Chrome/130")
                .os("Windows")
                .location("Chennai, India")
                .geo(new double[]{13.08, 80.27})
                .build();

        check("Session builder initializes active session", s.isActive() && !s.expired(Instant.now()), "Session not active");
        check("Session baseline risk is 0", s.risk() == 0, "Risk: " + s.risk());

        // Snapshot inner class
        Session.Snapshot snap = s.new Snapshot();
        check("Session.Snapshot inner class functionality", snap.info().contains("49.37.12.8"), "Snapshot: " + snap.info());

        // Method chaining & token rotation
        String oldToken = s.getToken();
        s.touch().rotate();
        check("Session token rotation", !oldToken.equals(s.getToken()), "Token did not rotate");

        // Copy constructor
        Session copy = new Session(s);
        check("Session copy constructor", copy.getToken().equals(s.getToken()) && copy.getUser().equals(s.getUser()), "Copy constructor mismatch");

        // AutoCloseable revocation
        try (Session temp = s) {
            temp.close();
        }
        check("Session close/revoke invalidates session", !s.isActive(), "Session remained active after close");
    }

    // 7. Legitimate Access Evaluation
    private static void testRiskEngineLegitimateAccess() {
        System.out.println("\n--- 7. Testing Legitimate User Access Evaluation ---");
        RiskEngine engine = new RiskEngine();
        User priya = new User("priya", "CyberGuard#2026");
        Session baseline = new Session.Builder()
                .user(priya)
                .ip("49.37.12.8")
                .agent("Mozilla/5.0 Chrome/130")
                .geo(new double[]{13.08, 80.27})
                .build();

        // Legitimate client request with same context
        Session incoming = new Session.Builder()
                .user(priya)
                .token(baseline.getToken())
                .ip("49.37.12.8")
                .agent("Mozilla/5.0 Chrome/130")
                .geo(new double[]{13.08, 80.27})
                .build();

        RiskEngine.Result result = engine.evaluateComprehensive(baseline, incoming);
        check("Legitimate user risk score is 0", result.score() == 0, "Score was: " + result.score());
        check("Legitimate user decision is ALLOW", "ALLOW".equals(result.decision()), "Decision: " + result.decision());
    }

    // 8. Simulation 1: Moscow Replay Attack
    private static void testSimulation1MoscowReplayAttack() {
        System.out.println("\n--- 8. Testing Simulation 1: Moscow Session Replay Attack ---");
        RiskEngine engine = new RiskEngine();
        User priya = new User("priya", "CyberGuard#2026");

        // Victim baseline (Chennai, India)
        Session victim = new Session.Builder()
                .user(priya)
                .ip("49.37.12.8")
                .agent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/130.0")
                .geo(new double[]{13.0827, 80.2707})
                .build();

        // Attacker simulated in Moscow, Russia with Firefox on Linux
        String attackerIp = "95.24.88.3";
        String attackerUa = "Mozilla/5.0 (X11; Linux x86_64; rv:131.0) Gecko/20100101 Firefox/131.0";
        HijackAttempt attackerAttempt = new HijackAttempt(
                victim, attackerIp, attackerUa,
                AttackType.IMPOSSIBLE_TRAVEL, 0.05,
                "Simulated replay from Moscow"
        );

        RiskEngine.Result eval = engine.evaluateComprehensive(victim, attackerAttempt);
        check("Moscow attacker risk score is 100", eval.score() == 100, "Score was: " + eval.score());
        check("Moscow attacker decision is ACCESS_DENIED", "ACCESS_DENIED".equals(eval.decision()), "Decision: " + eval.decision());
        check("Triggered impossible travel signal", eval.triggers().stream().anyMatch(t -> t.toLowerCase().contains("impossible travel")), "No impossible travel trigger");
        check("Triggered IP mismatch signal", eval.triggers().stream().anyMatch(t -> t.toLowerCase().contains("ip mismatch")), "No IP mismatch trigger");
        check("Triggered device context mismatch signal", eval.triggers().stream().anyMatch(t -> t.toLowerCase().contains("device context")), "No device mismatch trigger");
    }

    // 9. Simulation 2: Honey Token Decoy Trap
    private static void testSimulation2HoneyTokenTrapTrigger() {
        System.out.println("\n--- 9. Testing Simulation 2: Honey Token Decoy Trap ---");
        RiskEngine engine = new RiskEngine();
        String decoy = HoneyToken.anyDecoy();

        Session incomingWithHoneyToken = new Session.Builder()
                .token(decoy)
                .ip("95.24.88.77")
                .agent("Python-requests/2.31.0")
                .build();

        RiskEngine.Result eval = engine.evaluateComprehensive(null, incomingWithHoneyToken);
        check("Honey token risk score is 100", eval.score() == 100, "Score was: " + eval.score());
        check("Honey token decision is ACCESS_DENIED", "ACCESS_DENIED".equals(eval.decision()), "Decision: " + eval.decision());
        check("Triggered honey token decoy explanation", eval.primaryReason().toLowerCase().contains("honey token"), "Reason: " + eval.primaryReason());
    }

    // 10. Unknown & Expired Session Tokens
    private static void testUnknownAndExpiredTokens() {
        System.out.println("\n--- 10. Testing Unknown & Expired Token Rejection ---");
        RiskEngine engine = new RiskEngine();
        User priya = new User("priya", "CyberGuard#2026");

        // Expired session baseline
        Session expiredSession = new Session.Builder()
                .user(priya)
                .ip("49.37.12.8")
                .agent("Chrome/130")
                .geo(new double[]{13.08, 80.27})
                .expiresAt(Instant.now().minusSeconds(100))
                .build();

        Session incoming = new Session.Builder()
                .user(priya)
                .token(expiredSession.getToken())
                .ip("49.37.12.8")
                .agent("Chrome/130")
                .geo(new double[]{13.08, 80.27})
                .build();

        RiskEngine.Result eval = engine.evaluateComprehensive(expiredSession, incoming);
        check("Expired session evaluation flags expiration", eval.triggers().stream().anyMatch(t -> t.toLowerCase().contains("expired")), "No expiration trigger");
    }

    // 11. SQL Schema & Demo Queries Syntax Integrity
    private static void testDatabaseSchemaAndQuerySyntax() {
        System.out.println("\n--- 11. Testing database/schema.sql & demo_queries.sql Integrity ---");
        try {
            File schemaFile = new File("database/schema.sql");
            check("database/schema.sql exists", schemaFile.exists(), "File not found");
            String schemaContent = Files.readString(schemaFile.toPath());
            check("schema.sql defines database session_hijack_db", schemaContent.contains("session_hijack_db"), "Missing database name");
            check("schema.sql defines table users", schemaContent.contains("CREATE TABLE IF NOT EXISTS users"), "Missing users table");
            check("schema.sql defines table sessions", schemaContent.contains("CREATE TABLE IF NOT EXISTS sessions"), "Missing sessions table");
            check("schema.sql defines table audit_log", schemaContent.contains("CREATE TABLE IF NOT EXISTS audit_log"), "Missing audit_log table");
            check("schema.sql defines table honey_tokens", schemaContent.contains("CREATE TABLE IF NOT EXISTS honey_tokens"), "Missing honey_tokens table");
            check("schema.sql defines table hijack_attempts", schemaContent.contains("CREATE TABLE IF NOT EXISTS hijack_attempts"), "Missing hijack_attempts table");

            // Verify demo queries file
            File queriesFile = new File("database/demo_queries.sql");
            check("database/demo_queries.sql exists", queriesFile.exists(), "File not found");
            String queryContent = Files.readString(queriesFile.toPath());
            check("demo_queries.sql has SHOW TABLES query", queryContent.contains("SHOW TABLES;"), "Missing SHOW TABLES");
            check("demo_queries.sql has 30 honey tokens verification query", queryContent.contains("total_honey_tokens"), "Missing honey tokens query");
            check("demo_queries.sql has Moscow replay queries", queryContent.contains("Moscow"), "Missing Moscow queries");
        } catch (Exception e) {
            check("SQL files inspection", false, e.getMessage());
        }
    }

    // 12. JDBC Driver Availability
    private static void testJdbcDriverAvailability() {
        System.out.println("\n--- 12. Testing MySQL Connector/J JDBC Driver Availability ---");
        try {
            Class.forName("com.mysql.cj.jdbc.Driver");
            check("MySQL Connector/J Driver (com.mysql.cj.jdbc.Driver) loaded from JAR", true, "");
        } catch (ClassNotFoundException e) {
            check("MySQL Connector/J Driver loaded", false, e.getMessage());
        }
    }
}
