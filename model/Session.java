package model;

import util.TokenUtil;

import java.io.Serializable;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;

/**
 * Domain entity representing an authenticated user session.
 * Demonstrates Object-Oriented principles: Aggregation, Inner Classes,
 * Builder Pattern, Copy Constructor, Interface Implementation, Method Chaining.
 */
public class Session extends Entity implements Serializable, Cloneable, Detectable, AutoCloseable {

    public static final long TIMEOUT_SECS = 1800; // 30 minutes default session lifetime
    private static final DateTimeFormatter FORMATTER = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss")
            .withZone(ZoneId.systemDefault());

    private final User user; // Object aggregation
    private String token;
    private String ip;
    private String userAgent;
    private String browser;
    private String os;
    private String location;
    private double[] geo;
    private Instant createdAt = Instant.now();
    private Instant lastActive = Instant.now();
    private Instant expiresAt = Instant.now().plusSeconds(TIMEOUT_SECS);
    private boolean active = true;
    private Instant revokedAt = null;

    public Session(User user, String ip, String userAgent, double[] geo) {
        super();
        this.user = user;
        this.ip = ip;
        this.userAgent = userAgent;
        this.geo = (geo != null && geo.length >= 2) ? geo : new double[]{13.0827, 80.2707};
        this.token = TokenUtil.newToken();
        this.browser = "Unknown";
        this.os = "Unknown";
        this.location = "Unknown";
    }

    public Session(User user, String token, String ip, String userAgent, String browser,
                   String os, String location, double[] geo, Instant createdAt,
                   Instant lastActive, Instant expiresAt, boolean active, Instant revokedAt) {
        super();
        this.user = user;
        this.token = token;
        this.ip = ip;
        this.userAgent = userAgent;
        this.browser = browser;
        this.os = os;
        this.location = location;
        this.geo = (geo != null && geo.length >= 2) ? geo : new double[]{13.0827, 80.2707};
        this.createdAt = createdAt != null ? createdAt : Instant.now();
        this.lastActive = lastActive != null ? lastActive : Instant.now();
        this.expiresAt = expiresAt != null ? expiresAt : Instant.now().plusSeconds(TIMEOUT_SECS);
        this.active = active;
        this.revokedAt = revokedAt;
    }

    /** Copy constructor */
    public Session(Session other) {
        this(other.user, other.token, other.ip, other.userAgent, other.browser,
             other.os, other.location, other.geo.clone(), other.createdAt,
             other.lastActive, other.expiresAt, other.active, other.revokedAt);
    }

    /** Method chaining: rotates session token */
    public Session rotate() {
        this.token = TokenUtil.newToken();
        return this;
    }

    /** Method chaining: touch session with current timestamp */
    public Session touch() {
        return touch(Instant.now());
    }

    /** Overloaded touch method */
    public Session touch(Instant t) {
        this.lastActive = t;
        return this;
    }

    public boolean expired(Instant now) {
        return !active || (now != null && now.isAfter(expiresAt));
    }

    public void revoke() {
        this.active = false;
        this.revokedAt = Instant.now();
    }

    @Override
    public void close() {
        revoke(); // Destructor / cleanup equivalent
    }

    @Override
    public int risk() {
        return 0; // Legitimate active session has base risk 0
    }

    @Override
    public Session clone() {
        try {
            Session cloned = (Session) super.clone();
            cloned.geo = this.geo != null ? this.geo.clone() : null;
            return cloned;
        } catch (CloneNotSupportedException e) {
            throw new AssertionError(e);
        }
    }

    @Override
    public void display() {
        System.out.printf("Session #%d [%s]: User=%s, IP=%s, Browser=%s, Active=%b%n",
                getId(), token, (user != null ? user.getUsername() : "none"), ip, browser, active);
    }

    // Getters and Setters
    public User getUser() { return user; }
    public String getToken() { return token; }
    public void setToken(String token) { this.token = token; }
    public String getIp() { return ip; }
    public void setIp(String ip) { this.ip = ip; }
    public String getUserAgent() { return userAgent; }
    public void setUserAgent(String userAgent) { this.userAgent = userAgent; }
    public String getBrowser() { return browser; }
    public void setBrowser(String browser) { this.browser = browser; }
    public String getOs() { return os; }
    public void setOs(String os) { this.os = os; }
    public String getLocation() { return location; }
    public void setLocation(String location) { this.location = location; }
    public double[] getGeo() { return geo; }
    public void setGeo(double[] geo) { this.geo = geo; }
    public Instant getCreatedAt() { return createdAt; }
    public Instant getLastActive() { return lastActive; }
    public Instant getExpiresAt() { return expiresAt; }
    public boolean isActive() { return active; }
    public Instant getRevokedAt() { return revokedAt; }

    public String getCreatedAtFormatted() {
        return FORMATTER.format(createdAt);
    }

    public String getExpiresAtFormatted() {
        return FORMATTER.format(expiresAt);
    }

    /** Inner class demonstration */
    public class Snapshot {
        public String info() {
            return ip + "@" + lastActive + " (" + browser + " on " + os + ")";
        }
        public Session session() {
            return Session.this;
        }
    }

    /** Static nested Builder class demonstration */
    public static class Builder {
        private User user;
        private String token;
        private String ip = "127.0.0.1";
        private String userAgent = "";
        private String browser = "Unknown";
        private String os = "Unknown";
        private String location = "Unknown";
        private double[] geo = new double[]{13.0827, 80.2707};
        private Instant createdAt = Instant.now();
        private Instant expiresAt = Instant.now().plusSeconds(TIMEOUT_SECS);

        public Builder user(User u) { this.user = u; return this; }
        public Builder token(String t) { this.token = t; return this; }
        public Builder ip(String i) { this.ip = i; return this; }
        public Builder agent(String a) { this.userAgent = a; return this; }
        public Builder browser(String b) { this.browser = b; return this; }
        public Builder os(String o) { this.os = o; return this; }
        public Builder location(String l) { this.location = l; return this; }
        public Builder geo(double[] g) { this.geo = g; return this; }
        public Builder createdAt(Instant c) { this.createdAt = c; return this; }
        public Builder expiresAt(Instant e) { this.expiresAt = e; return this; }

        public Session build() {
            Session s = new Session(user, ip, userAgent, geo);
            if (token != null) s.setToken(token);
            s.setBrowser(browser);
            s.setOs(os);
            s.setLocation(location);
            s.createdAt = createdAt;
            s.expiresAt = expiresAt;
            return s;
        }
    }
}
