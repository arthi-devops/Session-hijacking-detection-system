package model;

/**
 * Enumeration of session hijacking and intrusion attack types with risk weights.
 */
public enum AttackType {
    TOKEN_REPLAY(30, "Session token replayed from differing IP address"),
    DEVICE_MISMATCH(25, "Client device/browser fingerprint mismatch"),
    IMPOSSIBLE_TRAVEL(45, "Impossible geographic travel velocity detected"),
    HONEY_TOKEN(100, "Triggered decoy honey token trap"),
    INVALID_TOKEN(95, "Unissued or random invalid session token attempt"),
    EXPIRED_SESSION(85, "Replay attempt on expired or revoked session");

    private final int weight;
    private final String description;

    AttackType(int weight, String description) {
        this.weight = weight;
        this.description = description;
    }

    public int weight() {
        return weight;
    }

    public String description() {
        return description;
    }
}
