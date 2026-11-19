package logging;
import java.io.*; import java.time.*; import java.time.format.DateTimeFormatter;
public class SessionLogger extends AuditLogger {
    private static final DateTimeFormatter F = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");
    private final File file;
    public SessionLogger(String path){ file = new File(path); }
    @Override public void log(String level, Object data){
        try (PrintWriter w = new PrintWriter(new BufferedWriter(new FileWriter(file, true)))) {
            w.println("[" + LocalDateTime.now().format(F) + "] " + level + " " + data);
        } catch (IOException e){ System.err.println("log failed: " + e.getMessage()); }
        finally { /* writer already closed by try-with-resources */ }
    }
}
