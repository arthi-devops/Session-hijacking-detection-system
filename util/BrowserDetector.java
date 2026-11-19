package util;
import java.util.regex.*;

/** Works out the browser and OS from the User-Agent header the browser sends. */
public final class BrowserDetector {
    private BrowserDetector(){}

    public record Info(String name, String version, String os) {
        public String label(){ return version.isEmpty() ? name : name + "/" + version; }
    }
    private record Rule(String name, Pattern p) {}

    // ORDER MATTERS: Edge, Opera, Samsung and Vivaldi all contain "Chrome/" in their UA,
    // and Chrome contains "Safari/", so the most specific names are tested first.
    private static final Rule[] RULES = {
        new Rule("Edge",             Pattern.compile("(?:Edg|EdgA|EdgiOS|Edge)/([\\d.]+)")),
        new Rule("Opera",            Pattern.compile("(?:OPR|OPiOS|Opera)/([\\d.]+)")),
        new Rule("Samsung Internet", Pattern.compile("SamsungBrowser/([\\d.]+)")),
        new Rule("Vivaldi",          Pattern.compile("Vivaldi/([\\d.]+)")),
        new Rule("Firefox",          Pattern.compile("(?:Firefox|FxiOS)/([\\d.]+)")),
        new Rule("Chrome",           Pattern.compile("(?:Chrome|CriOS)/([\\d.]+)")),
        new Rule("Safari",           Pattern.compile("Version/([\\d.]+).*Safari/")),
    };

    /** @param brave true if the page itself detected Brave (Brave hides itself in the UA string) */
    public static Info detect(String ua, boolean brave){
        if (ua == null) ua = "";
        String name = "Unknown", ver = "";
        for (Rule r : RULES) {
            Matcher m = r.p().matcher(ua);
            if (m.find()) { name = r.name(); ver = m.group(1).split("\\.")[0]; break; }
        }
        if (brave && name.equals("Chrome")) name = "Brave";
        return new Info(name, ver, os(ua));
    }
    private static String os(String ua){
        if (ua.contains("Windows"))                                   return "Windows";
        if (ua.contains("Android"))                                   return "Android";
        if (ua.contains("iPhone") || ua.contains("iPad"))             return "iOS";
        if (ua.contains("Macintosh") || ua.contains("Mac OS X"))      return "macOS";
        if (ua.contains("CrOS"))                                      return "ChromeOS";
        if (ua.contains("Linux") || ua.contains("X11"))               return "Linux";
        return "Unknown";
    }
}
