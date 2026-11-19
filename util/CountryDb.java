package util;

import java.util.List;
import java.util.concurrent.ThreadLocalRandom;

/** Countries the attacker can appear to connect from. */
public final class CountryDb {
    private CountryDb() {}

    public record Country(String name, String city, double lat, double lon, String ipPrefix) {
        public double[] geo() { return new double[]{lat, lon}; }
        public String sampleIp() {
            return ipPrefix + "." + ThreadLocalRandom.current().nextInt(1, 255);
        }
    }

    public static final List<Country> ALL = List.of(
        new Country("Russia",      "Moscow",       55.75,  37.62, "95.24.88"),
        new Country("Nigeria",     "Lagos",         6.52,   3.37, "102.89.45"),
        new Country("Brazil",      "Sao Paulo",   -23.55, -46.63, "177.34.12"),
        new Country("Vietnam",     "Hanoi",        21.03, 105.85, "113.160.7"),
        new Country("Ukraine",     "Kyiv",         50.45,  30.52, "92.112.6"),
        new Country("Indonesia",   "Jakarta",      -6.21, 106.85, "114.122.9"),
        new Country("Netherlands", "Amsterdam",    52.37,   4.90, "185.107.4"),
        new Country("Ghana",       "Accra",         5.60,  -0.19, "41.205.1"),
        new Country("Turkey",      "Istanbul",     41.01,  28.98, "78.180.3"),
        new Country("Argentina",   "Buenos Aires", -34.60, -58.38, "190.19.2")
    );

    public static Country random() {
        return ALL.get(ThreadLocalRandom.current().nextInt(ALL.size()));
    }

    public static Country byName(String name) {
        if (name == null) return null;
        for (Country c : ALL) if (c.name().equalsIgnoreCase(name.trim())) return c;
        return null;
    }
}