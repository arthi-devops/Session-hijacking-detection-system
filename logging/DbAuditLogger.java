package logging;

import db.Db;

import java.sql.SQLException;

/**
 * Audit Logger that persists immutable security records into MySQL's audit_log table,
 * while also mirroring entries to audit.log text file for convenient terminal inspection.
 */
public class DbAuditLogger extends AuditLogger {

    private final SessionLogger fileLogger = new SessionLogger("audit.log");

    public record Entry(
            String level,
            String eventType,
            String username,
            Integer userId,
            String sessionToken,
            String sourceIp,
            String sourceLocation,
            String browser,
            String os,
            Integer riskScore,
            String decision,
            String reason,
            String details
    ) {
        public static Entry note(String level, String eventType, String message) {
            return new Entry(level, eventType, null, null, null, null, null, null, null, null, null, message, message);
        }
    }

    @Override
    public void log(String level, Object data) {
        write(Entry.note(level, "SYSTEM_NOTE", String.valueOf(data)));
    }

    public void write(Entry e) {
        // 1. Mirror to local text audit log
        String fileMsg = String.format("event=%s user=%s session=%s ip=%s loc=\"%s\" score=%s decision=%s reason=\"%s\"",
                e.eventType(),
                e.username() != null ? e.username() : "-",
                e.sessionToken() != null ? (e.sessionToken().length() > 16 ? e.sessionToken().substring(0, 16) + "..." : e.sessionToken()) : "-",
                e.sourceIp() != null ? e.sourceIp() : "-",
                e.sourceLocation() != null ? e.sourceLocation() : "-",
                e.riskScore() != null ? e.riskScore() : "-",
                e.decision() != null ? e.decision() : "-",
                e.reason() != null ? e.reason() : "-");
        fileLogger.log(e.level(), fileMsg);

        // 2. Primary database-backed audit trail in MySQL
        try {
            Db.insertAudit(
                    e.level(),
                    e.eventType(),
                    e.username(),
                    e.userId(),
                    e.sessionToken(),
                    e.sourceIp(),
                    e.sourceLocation(),
                    e.browser(),
                    e.os(),
                    e.riskScore(),
                    e.decision(),
                    e.reason(),
                    e.details()
            );
        } catch (SQLException ex) {
            System.err.println("[AUDIT WRITE WARNING] MySQL audit record failed: " + ex.getMessage());
        }
    }
}