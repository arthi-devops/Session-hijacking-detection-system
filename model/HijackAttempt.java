package model;

import util.GeoLocator;

/**
 * Domain entity representing an intercepted session hijacking attempt.
 * Calculates travel speed between victim's legitimate origin and attacker's incoming origin.
 */
public final class HijackAttempt extends Session {

    private final AttackType type;
    private final double speedKmh;
    private final double distanceKm;
    private final double hoursElapsed;
    private final String targetSessionToken;
    private final String detectionReason;

    public HijackAttempt(Session victim, String ip, String ua, AttackType type, double hours) {
        this(victim, ip, ua, type, hours, "Session replay detected");
    }

    public HijackAttempt(Session victim, String ip, String ua, AttackType type, double hours, String reason) {
        super(victim != null ? victim.getUser() : null, ip, ua, GeoLocator.locate(ip));
        this.type = type;
        this.targetSessionToken = victim != null ? victim.getToken() : "UNKNOWN";
        this.hoursElapsed = Math.max(hours, 1e-4);

        double[] victimGeo = (victim != null && victim.getGeo() != null)
                ? victim.getGeo()
                : new double[]{13.0827, 80.2707};

        this.distanceKm = GeoLocator.haversineKm(victimGeo, getGeo());
        this.speedKmh = this.distanceKm / this.hoursElapsed;
        this.detectionReason = reason;
        setLocation(GeoLocator.locationName(ip));
    }

    public AttackType getType() { return type; }
    public double getSpeedKmh() { return speedKmh; }
    public double getDistanceKm() { return distanceKm; }
    public double getHoursElapsed() { return hoursElapsed; }
    public String getTargetSessionToken() { return targetSessionToken; }
    public String getDetectionReason() { return detectionReason; }

    @Override
    public int risk() {
        return type.weight();
    }

    @Override
    public void display() {
        System.out.printf("HIJACK ATTEMPT [%s]: Target=%s, Distance=%.1f km, Speed=%.0f km/h, Reason=%s%n",
                type, targetSessionToken, distanceKm, speedKmh, detectionReason);
    }
}
