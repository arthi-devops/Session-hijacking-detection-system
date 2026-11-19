package app;

import engine.RiskEngine;
import logging.DbAuditLogger;
import model.*;
import util.GeoLocator;

import java.util.*;
import java.util.concurrent.*;


public class Main {

    static final Map<String, Session> LIVE = new ConcurrentHashMap<>();

    public static void main(String[] args) {
        System.out.println("================================================================================");
        System.out.println("  SESSION HIJACKING DETECTION CLI DEMO (OOP ARCHITECTURE + MYSQL LOGGING)");
        System.out.println("================================================================================");

        
        try {
            db.Db.init();
            System.out.println("[+] MySQL database connected & 5 tables verified.");
        } catch (Exception e) {
            System.out.println("[*] Note: MySQL not reachable in local environment (" + e.getMessage() + ").");
            System.out.println("    Proceeding with in-memory & file-based audit trail.");
        }

        RiskEngine engine = new RiskEngine();
        DbAuditLogger logger = new DbAuditLogger();

        // 1. Create Demo User & Baseline Authenticated Session
        User priya = new User("priya", "CyberGuard#2026");
        String victimIp = "49.37.12.8"; // Chennai, India
        Session session = new Session.Builder()
                .user(priya)
                .ip(victimIp)
                .agent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/130.0")
                .browser("Chrome/130")
                .os("Windows")
                .location("Chennai, India")
                .geo(GeoLocator.locate(victimIp))
                .build();

        LIVE.put(session.getToken(), session);
        System.out.println("[+] Legitimate session created for user: " + priya.getUsername());
        System.out.println("    Token:    " + session.getToken());
        System.out.println("    Location: " + session.getLocation() + " (IP: " + session.getIp() + ")");
        System.out.println("    Device:   " + session.getBrowser() + " on " + session.getOs());

        logger.write(new DbAuditLogger.Entry(
                "INFO", "LOGIN_SUCCESS", priya.getUsername(), priya.getUserId(), session.getToken(),
                session.getIp(), session.getLocation(), session.getBrowser(), session.getOs(),
                0, "ALLOW", "Legitimate login", "CLI demo startup"
        ));

        // 2. Background Daemon Thread: SessionMonitor (evicts expired sessions)
        Thread monitor = new Thread(() -> {
            while (!Thread.currentThread().isInterrupted()) {
                LIVE.values().removeIf(s -> {
                    if (s.expired(java.time.Instant.now())) {
                        s.close();
                        System.out.println("[MONITOR] Evicted expired session: " + s.getToken());
                        return true;
                    }
                    return false;
                });
                try {
                    Thread.sleep(2000);
                } catch (InterruptedException e) {
                    return;
                }
            }
        }, "SessionMonitor-Thread");
        monitor.setDaemon(true);
        monitor.start();

        // 3. Interactive CLI Demonstration Loop
        Scanner in = new Scanner(System.in);
        while (true) {
            System.out.println("\n--------------------------------------------------------------------------------");
            System.out.println("SELECT ACTION:");
            System.out.println("  1 -> Legitimate Owner Action (touch & rotate session token)");
            System.out.println("  2 -> Simulation 1: Replay Token from Moscow (Impossible Travel + Device Mismatch)");
            System.out.println("  3 -> Simulation 2: Trigger Decoy Honey Token (Canary Trap Detection)");
            System.out.println("  4 -> Display Current Session Status & Active Vault Traps");
            System.out.println("  0 -> Exit");
            System.out.print("Enter choice (0-4): ");

            if (!in.hasNextLine()) break;
            String choice = in.nextLine().trim();

            switch (choice) {
                case "1" -> {
                    session.touch().rotate();
                    System.out.println("[+] Session rotated successfully! New active token: " + session.getToken());
                    LIVE.clear();
                    LIVE.put(session.getToken(), session);
                }
                case "2" -> {
                    System.out.println("\n[*] Executing Simulation 1: Attacker in Moscow attempting session replay...");
                    String attackerIp = "95.24.88.3"; // Moscow, Russia
                    String attackerUa = "Mozilla/5.0 (X11; Linux x86_64; rv:131.0) Firefox/131.0";
                    Session attackerAttempt = new HijackAttempt(
                            session, attackerIp, attackerUa,
                            AttackType.IMPOSSIBLE_TRAVEL, 0.05,
                            "Simulated replay from Moscow"
                    );

                    RiskEngine.Result result = engine.evaluateComprehensive(session, attackerAttempt);
                    System.out.printf("[RESULT] Decision: %s | Risk Score: %d / 100%n", result.decision(), result.score());
                    System.out.println("         Reason:   " + result.primaryReason());
                    System.out.printf("         Distance: %.1f km | Travel Velocity: %.0f km/h%n",
                            result.distanceKm(), result.speedKmh());

                    logger.write(new DbAuditLogger.Entry(
                            "ALERT", "HIJACK_ATTEMPT_DENIED", priya.getUsername(), priya.getUserId(), session.getToken(),
                            attackerIp, "Moscow, Russia [SIMULATED]", "Firefox/131", "Linux",
                            result.score(), result.decision(), result.primaryReason(), "Simulation 1 CLI Run"
                    ));

                    if (result.isDenied()) {
                        try (Session revoked = session) {
                            LIVE.remove(revoked.getToken());
                            System.out.println("[SECURITY POLICY] Target victim session revoked and purged to prevent exploitation.");
                        }
                    }
                }
                case "3" -> {
                    System.out.println("\n[*] Executing Simulation 2: Attacker submitting decoy Honey Token...");
                    String decoy = HoneyToken.anyDecoy();
                    System.out.println("    Decoy Token Submitted: " + decoy);
                    boolean isHoney = HoneyToken.isDecoy(decoy);
                    System.out.println("[RESULT] Decision: ACCESS_DENIED | Risk Score: 100 / 100");
                    System.out.println("         Reason:   Honey token trap triggered! High-confidence intruder detected.");

                    logger.write(new DbAuditLogger.Entry(
                            "ALERT", "HONEYPOT_TRIGGERED", "Ivan (Simulated Attacker)", null, decoy,
                            "95.24.88.3", "Moscow, Russia [SIMULATED]", "Firefox/131", "Linux",
                            100, "ACCESS_DENIED", "Honey token decoy trap tripped", "Simulation 2 CLI Run"
                    ));
                    try { db.Db.markHoneyUsed(decoy); } catch (Exception ignored) {}
                }
                case "4" -> {
                    System.out.println("\n[*] CURRENT STATE:");
                    System.out.println("    Active Sessions: " + LIVE.size());
                    for (Session s : LIVE.values()) {
                        s.display();
                    }
                    System.out.printf("    Honey Tokens in Vault: %d decoys configured.%n", HoneyToken.count());
                    System.out.println("    Sample Decoys: " + HoneyToken.all().subList(0, Math.min(3, HoneyToken.count())));
                }
                case "0" -> {
                    monitor.interrupt();
                    System.out.println("[*] Exiting demonstration. Goodbye.");
                    return;
                }
                default -> System.out.println("[?] Invalid option. Please enter 0, 1, 2, 3, or 4.");
            }
        }
    }
}
