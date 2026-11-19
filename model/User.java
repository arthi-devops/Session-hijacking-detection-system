package model;

import util.TokenUtil;

/**
 * Represents an authenticated user in the system with salted password credentials.
 */
public class User extends Entity {

    private final String username;
    private final String passwordHash;
    private final String salt;
    private final boolean active;

    public User() {
        this("guest", "guest123");
    }

    public User(String username, String password) {
        super();
        this.username = username;
        this.salt = TokenUtil.generateSalt();
        this.passwordHash = TokenUtil.hashPassword(password, this.salt);
        this.active = true;
    }

    public User(int userId, String username, String passwordHash, String salt, boolean active) {
        super(userId);
        this.username = username;
        this.passwordHash = passwordHash;
        this.salt = salt;
        this.active = active;
    }

    public int getUserId() {
        return getId();
    }

    public String getUsername() {
        return username;
    }

    public String getPasswordHash() {
        return passwordHash;
    }

    public String getSalt() {
        return salt;
    }

    public boolean isActive() {
        return active;
    }

    /**
     * Validates candidate raw password using salted constant-time comparison.
     */
    public boolean isPasswordValid(String candidatePassword) {
        if (candidatePassword == null) return false;
        return TokenUtil.verifyPassword(candidatePassword, this.salt, this.passwordHash);
    }

    @Override
    public void display() {
        System.out.printf("User #%d: %s (Active: %b)%n", getId(), username, active);
    }
}
