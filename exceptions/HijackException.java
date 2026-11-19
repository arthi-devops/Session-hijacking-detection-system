package exceptions;

/**
 * Custom checked exception thrown when a session hijacking violation,
 * honey-token trigger, or unauthorized replay is intercepted.
 */
public class HijackException extends Exception {

    private final int riskScore;
    private final String sessionToken;

    public HijackException(String message) {
        this(message, null, 100, null);
    }

    public HijackException(String message, int riskScore, String sessionToken) {
        this(message, null, riskScore, sessionToken);
    }

    public HijackException(String message, Throwable cause) {
        this(message, cause, 100, null);
    }

    public HijackException(String message, Throwable cause, int riskScore, String sessionToken) {
        super(message, cause);
        this.riskScore = riskScore;
        this.sessionToken = sessionToken;
    }

    public int getRiskScore() {
        return riskScore;
    }

    public String getSessionToken() {
        return sessionToken;
    }
}
