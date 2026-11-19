package util;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;

/**
 * Cryptographic token and password hashing utility.
 * Utilizes Java's SecureRandom and SHA-256 digest with per-user salting.
 */
public final class TokenUtil {

    private static final SecureRandom RNG = new SecureRandom();

    private TokenUtil() {}

    /**
     * Computes the raw SHA-256 hash of a string.
     */
    public static String sha256(String s) {
        if (s == null) return "";
        try {
            byte[] d = MessageDigest.getInstance("SHA-256").digest(s.getBytes(StandardCharsets.UTF_8));
            return bytesToHex(d);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 algorithm unavailable", e);
        }
    }

    /**
     * Generates a 64-character cryptographically secure random session token (256 bits).
     */
    public static String newToken() {
        byte[] bytes = new byte[32];
        RNG.nextBytes(bytes);
        return bytesToHex(bytes);
    }

    /**
     * Generates a uniquely prefixed decoy honey token.
     */
    public static String newHoneyToken() {
        byte[] bytes = new byte[16];
        RNG.nextBytes(bytes);
        return "HT-" + bytesToHex(bytes);
    }

    /**
     * Generates a 32-character hex salt (128 bits).
     */
    public static String generateSalt() {
        byte[] salt = new byte[16];
        RNG.nextBytes(salt);
        return bytesToHex(salt);
    }

    /**
     * Computes a salted password hash: SHA-256(salt + password).
     */
    public static String hashPassword(String password, String salt) {
        if (password == null) password = "";
        if (salt == null) salt = "";
        return sha256(salt + password);
    }

    /**
     * Verifies password against expected hash in constant time to resist timing attacks.
     */
    public static boolean verifyPassword(String password, String salt, String expectedHash) {
        if (password == null || salt == null || expectedHash == null) return false;
        String computed = hashPassword(password, salt);
        byte[] a = computed.getBytes(StandardCharsets.UTF_8);
        byte[] b = expectedHash.getBytes(StandardCharsets.UTF_8);
        return MessageDigest.isEqual(a, b);
    }

    /**
     * Generates an array of n unique decoy honey tokens.
     */
    public static String[] decoys(int n) {
        Set<String> set = new HashSet<>();
        while (set.size() < n) {
            set.add(newHoneyToken());
        }
        String[] arr = set.toArray(new String[0]);
        Arrays.sort(arr);
        return arr;
    }

    private static String bytesToHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }
}
