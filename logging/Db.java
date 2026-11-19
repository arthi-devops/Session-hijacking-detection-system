package logging;

import java.sql.SQLException;
import java.time.Instant;

/**
 * Database access gateway for logging package.
 * Fully replaced SQLite process execution with MySQL JDBC implementation.
 * Zero dependency on SQLite CLI.
 */
public final class Db {

    private Db() {}

    /**
     * Initializes MySQL database connection and schema.
     */
    public static synchronized void init() {
        try {
            db.Db.init();
        } catch (SQLException e) {
            System.err.println("[MySQL ERROR in logging.Db.init]: " + e.getMessage());
        }
    }

    /**
     * Inserts an active session into MySQL sessions table.
     */
    public static void insertSession(String token, String username, String ip, String place,
                                     double lat, double lon, String browser, String os) {
        init();
        try {
            model.User u = db.Db.findUserByUsername(username);
            int userId = u != null ? u.getUserId() : 1;
            db.Db.insertSession(token, userId, ip, "UA", browser, os, place, Instant.now().plusSeconds(1800));
        } catch (SQLException e) {
            System.err.println("[MySQL ERROR inserting session]: " + e.getMessage());
        }
    }

    /**
     * Inserts an audit event into MySQL audit_log table.
     */
    public static void insertAudit(String level, String event, String session, String attackerName,
                                   String ip, String place, String browser, Integer score,
                                   String decision, String detail) {
        init();
        try {
            db.Db.insertAudit(level, event, attackerName, null, session, ip, place, browser,
                    "Unknown", score, decision, detail, detail);
        } catch (SQLException e) {
            System.err.println("[MySQL ERROR inserting audit log]: " + e.getMessage());
        }
    }
}
