package engine;

import model.AttackType;
import model.HoneyToken;
import model.Session;
import util.GeoLocator;

import java.time.Duration;
import java.time.Instant;
import java.util.*;

/**
 * Risk Assessment Engine implementing heuristic evaluation of session replay anomalies.
 * Iterates over polymorphic RiskCheck heuristics and determines access decisions.
 */
public class RiskEngine implements Iterable<RiskCheck> {

    public static final int THRESHOLD_DENY = 70;
    public static final int THRESHOLD_CHALLENGE = 40;
    public static final double MAX_COMMERCIAL_FLIGHT_SPEED_KMH = 900.0;

    private final List<RiskCheck> checks = new ArrayList<>();
    private final Map<String, Integer> weights = new HashMap<>(Map.of(
            "honey", AttackType.HONEY_TOKEN.weight(),
            "ip", AttackType.TOKEN_REPLAY.weight(),
            "agent", AttackType.DEVICE_MISMATCH.weight(),
            "travel", AttackType.IMPOSSIBLE_TRAVEL.weight(),
            "expired", 40
    ));

    public record Result(
            int score,
            String decision,
            String primaryReason,
            List<String> triggers,
            double distanceKm,
            double speedKmh
    ) {
        public boolean isDenied() {
            return "ACCESS_DENIED".equals(decision) || "TERMINATE".equals(decision);
        }
    }

    public RiskEngine() {
        // 1. Honey token trap detection
        checks.add(new RiskCheck() {
            @Override
            public int score(Session stored, Session incoming) {
                return (incoming != null && HoneyToken.isDecoy(incoming.getToken())) ? weights.get("honey") : 0;
            }
            @Override
            public String label() { return "HONEY_TOKEN_TRIGGER"; }
            @Override
            public String explain(Session s, Session inc) {
                return "Decoy honey token trap triggered by client";
            }
        });

        // 2. IP address deviation check
        checks.add(new RiskCheck() {
            @Override
            public int score(Session stored, Session incoming) {
                if (stored == null || incoming == null) return 0;
                String storedIp = stored.getIp() != null ? stored.getIp().trim() : "";
                String incomingIp = incoming.getIp() != null ? incoming.getIp().trim() : "";
                return storedIp.equalsIgnoreCase(incomingIp) ? 0 : weights.get("ip");
            }
            @Override
            public String label() { return "IP_MISMATCH"; }
            @Override
            public String explain(Session stored, Session inc) {
                return "IP mismatch: session established on " + stored.getIp() + ", replayed from " + inc.getIp();
            }
        });

        // 3. User-Agent / Device fingerprint mismatch check
        checks.add(new RiskCheck() {
            @Override
            public int score(Session stored, Session incoming) {
                if (stored == null || incoming == null) return 0;
                String sAgent = stored.getUserAgent() != null ? stored.getUserAgent().trim() : "";
                String iAgent = incoming.getUserAgent() != null ? incoming.getUserAgent().trim() : "";
                return sAgent.equalsIgnoreCase(iAgent) ? 0 : weights.get("agent");
            }
            @Override
            public String label() { return "DEVICE_CONTEXT_MISMATCH"; }
            @Override
            public String explain(Session stored, Session inc) {
                return "Device context mismatch: browser/OS signature differs from authenticated baseline";
            }
        });

        // 4. Impossible Travel Velocity check (Haversine distance vs elapsed time)
        checks.add(new RiskCheck() {
            @Override
            public int score(Session stored, Session incoming) {
                if (stored == null || incoming == null) return 0;
                double km = GeoLocator.haversineKm(stored.getGeo(), incoming.getGeo());
                if (km < 100.0) return 0; // negligible distance within same city

                Duration elapsed = Duration.between(stored.getLastActive(), Instant.now());
                double hours = Math.max(elapsed.toMillis() / 3600000.0, 1.0 / 3600.0); // min 1 second
                double speed = km / hours;

                return (speed > MAX_COMMERCIAL_FLIGHT_SPEED_KMH) ? weights.get("travel") : 0;
            }
            @Override
            public String label() { return "IMPOSSIBLE_TRAVEL"; }
            @Override
            public String explain(Session stored, Session incoming) {
                double km = GeoLocator.haversineKm(stored.getGeo(), incoming.getGeo());
                Duration elapsed = Duration.between(stored.getLastActive(), Instant.now());
                double hours = Math.max(elapsed.toMillis() / 3600000.0, 1.0 / 3600.0);
                double speed = km / hours;
                return String.format("Impossible travel velocity: %.0f km traversed in %.1f min (velocity %.0f km/h > threshold %.0f km/h)",
                        km, hours * 60.0, speed, MAX_COMMERCIAL_FLIGHT_SPEED_KMH);
            }
        });

        // 5. Session Expiration / Revocation check
        checks.add(new RiskCheck() {
            @Override
            public int score(Session stored, Session incoming) {
                if (stored == null) return weights.get("expired");
                return stored.expired(Instant.now()) ? weights.get("expired") : 0;
            }
            @Override
            public String label() { return "SESSION_EXPIRED"; }
            @Override
            public String explain(Session stored, Session incoming) {
                return "Session token has expired or was revoked";
            }
        });
    }

    /**
     * Evaluates stored session baseline against incoming request.
     */
    public <T extends Session> int evaluate(T stored, Session incoming) {
        int total = 0;
        for (RiskCheck c : this) {
            total += c.score(stored, incoming);
        }
        return Math.min(total, 100);
    }

    /**
     * Conducts comprehensive evaluation returning scores, explanations, and metrics.
     */
    public Result evaluateComprehensive(Session stored, Session incoming) {
        int total = 0;
        List<String> triggers = new ArrayList<>();
        StringBuilder primaryReason = new StringBuilder();

        double distKm = 0.0;
        double speedKmh = 0.0;
        if (stored != null && incoming != null) {
            distKm = GeoLocator.haversineKm(stored.getGeo(), incoming.getGeo());
            Duration elapsed = Duration.between(stored.getLastActive(), Instant.now());
            double hours = Math.max(elapsed.toMillis() / 3600000.0, 1.0 / 3600.0);
            speedKmh = distKm / hours;
        }

        for (RiskCheck c : checks) {
            int score = c.score(stored, incoming);
            if (score > 0) {
                total += score;
                String explanation = c.explain(stored, incoming);
                triggers.add(explanation);
                if (primaryReason.length() > 0) primaryReason.append("; ");
                primaryReason.append(explanation);
            }
        }

        total = Math.min(total, 100);
        String decision = decide(total);
        if (primaryReason.length() == 0) {
            primaryReason.append("All security checks passed. Context matches baseline.");
        }

        return new Result(total, decision, primaryReason.toString(), triggers, distKm, speedKmh);
    }

    /**
     * Maps numeric risk score to access decision.
     */
    public String decide(int score) {
        if (score >= THRESHOLD_DENY) return "ACCESS_DENIED";
        if (score >= THRESHOLD_CHALLENGE) return "CHALLENGE";
        return "ALLOW";
    }

    @Override
    public Iterator<RiskCheck> iterator() {
        return checks.iterator();
    }
}
