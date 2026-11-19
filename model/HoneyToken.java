package model;

import util.TokenUtil;

import java.util.*;

/**
 * Canary Honey Token entity.
 * Represents an unallocated decoy session identifier deployed to detect
 * token harvesting, scraping, or dictionary replay attempts.
 */
public class HoneyToken extends Session {

    private static final Set<String> DECOYS = new HashSet<>();

    static {
        // Initialize with default 30 decoys until DB loads
        for (String t : TokenUtil.decoys(30)) {
            DECOYS.add(t);
        }
    }

    public HoneyToken(User u) {
        super(u, "0.0.0.0", "decoy-trap", new double[]{0.0, 0.0});
    }

    public static boolean isDecoy(String token) {
        if (token == null) return false;
        return DECOYS.contains(token.trim());
    }

    public static String anyDecoy() {
        if (DECOYS.isEmpty()) return TokenUtil.newHoneyToken();
        return DECOYS.iterator().next();
    }

    public static void load(Collection<String> tokens) {
        if (tokens != null && !tokens.isEmpty()) {
            DECOYS.clear();
            for (String t : tokens) {
                if (t != null && !t.isBlank()) {
                    DECOYS.add(t.trim());
                }
            }
        }
    }

    public static List<String> all() {
        List<String> list = new ArrayList<>(DECOYS);
        Collections.sort(list);
        return Collections.unmodifiableList(list);
    }

    public static int count() {
        return DECOYS.size();
    }

    @Override
    public int risk() {
        return AttackType.HONEY_TOKEN.weight(); // Maximum risk score: 100
    }

    @Override
    public void display() {
        System.out.printf("HONEY_TOKEN Trap: Active Decoys in Vault = %d%n", DECOYS.size());
    }
}
