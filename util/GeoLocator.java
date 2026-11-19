package util;

import java.util.HashMap;
import java.util.Map;

/**
 * IP Geolocation and Haversine Distance Calculation Utility.
 * Provides offline deterministic location resolution for academic simulation.
 */
public class GeoLocator {

    private static final Map<String, double[]> GEO_MAP = new HashMap<>();
    private static final Map<String, String> NAME_MAP = new HashMap<>();

    static {
        // India (Default Victim Client)
        GEO_MAP.put("49.37", new double[]{13.0827, 80.2707});
        NAME_MAP.put("49.37", "Chennai, India");

        // Localhost default to legitimate client origin
        GEO_MAP.put("127.0", new double[]{13.0827, 80.2707});
        NAME_MAP.put("127.0", "Chennai, India (Localhost)");

        GEO_MAP.put("0:0", new double[]{13.0827, 80.2707});
        NAME_MAP.put("0:0", "Chennai, India (IPv6 Loopback)");

        // Russia (Moscow - Simulation 1 Attacker)
        GEO_MAP.put("95.24", new double[]{55.7558, 37.6173});
        NAME_MAP.put("95.24", "Moscow, Russia");

        // Nigeria (Lagos)
        GEO_MAP.put("102.89", new double[]{6.5244, 3.3792});
        NAME_MAP.put("102.89", "Lagos, Nigeria");

        // Brazil (Sao Paulo)
        GEO_MAP.put("177.34", new double[]{-23.5505, -46.6333});
        NAME_MAP.put("177.34", "Sao Paulo, Brazil");

        // Vietnam (Hanoi)
        GEO_MAP.put("113.160", new double[]{21.0285, 105.8542});
        NAME_MAP.put("113.160", "Hanoi, Vietnam");

        // Ukraine (Kyiv)
        GEO_MAP.put("92.112", new double[]{50.4501, 30.5234});
        NAME_MAP.put("92.112", "Kyiv, Ukraine");

        // Indonesia (Jakarta)
        GEO_MAP.put("114.122", new double[]{-6.2088, 106.8456});
        NAME_MAP.put("114.122", "Jakarta, Indonesia");

        // Netherlands (Amsterdam)
        GEO_MAP.put("185.107", new double[]{52.3676, 4.9041});
        NAME_MAP.put("185.107", "Amsterdam, Netherlands");

        // Ghana (Accra)
        GEO_MAP.put("41.205", new double[]{5.6037, -0.1870});
        NAME_MAP.put("41.205", "Accra, Ghana");

        // Turkey (Istanbul)
        GEO_MAP.put("78.180", new double[]{41.0082, 28.9784});
        NAME_MAP.put("78.180", "Istanbul, Turkey");

        // Argentina (Buenos Aires)
        GEO_MAP.put("190.19", new double[]{-34.6037, -58.3816});
        NAME_MAP.put("190.19", "Buenos Aires, Argentina");
    }

    /**
     * Resolves geographic coordinates [latitude, longitude] from an IP address.
     */
    public static double[] locate(String ip) {
        if (ip == null || ip.isBlank()) return new double[]{13.0827, 80.2707};
        String trimmed = ip.trim();
        for (Map.Entry<String, double[]> entry : GEO_MAP.entrySet()) {
            if (trimmed.startsWith(entry.getKey())) {
                return entry.getValue();
            }
        }
        return new double[]{13.0827, 80.2707};
    }

    /**
     * Resolves human-readable location label (City, Country).
     */
    public static String locationName(String ip) {
        if (ip == null || ip.isBlank()) return "Chennai, India";
        String trimmed = ip.trim();
        for (Map.Entry<String, String> entry : NAME_MAP.entrySet()) {
            if (trimmed.startsWith(entry.getKey())) {
                return entry.getValue();
            }
        }
        return "Chennai, India";
    }

    /**
     * Calculates great-circle distance between two coordinate pairs in kilometers using the Haversine formula.
     */
    public static double haversineKm(double[] a, double[] b) {
        if (a == null || b == null || a.length < 2 || b.length < 2) return 0.0;
        double r = 6371.0; // Earth's mean radius in km
        double dLat = Math.toRadians(b[0] - a[0]);
        double dLon = Math.toRadians(b[1] - a[1]);
        double sinLat = Math.sin(dLat / 2.0);
        double sinLon = Math.sin(dLon / 2.0);
        double x = sinLat * sinLat + Math.cos(Math.toRadians(a[0])) * Math.cos(Math.toRadians(b[0])) * sinLon * sinLon;
        double c = 2.0 * Math.atan2(Math.sqrt(x), Math.sqrt(1.0 - x));
        return r * c;
    }
}
