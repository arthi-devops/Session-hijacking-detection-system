package engine;

import model.Session;

/**
 * Functional interface representing an individual security heuristic risk evaluation.
 * Demonstrates functional programming and lambda expressions in Java.
 */
@FunctionalInterface
public interface RiskCheck {

    /**
     * Evaluates stored baseline session against incoming request session.
     * @return Risk penalty score (0 to 100)
     */
    int score(Session stored, Session incoming);

    default String label() {
        return getClass().getSimpleName();
    }

    default String explain(Session stored, Session incoming) {
        return label();
    }

    static RiskCheck of(String name, boolean condition, int weight) {
        return new RiskCheck() {
            @Override
            public int score(Session stored, Session incoming) {
                return condition ? weight : 0;
            }

            @Override
            public String label() {
                return name;
            }
        };
    }
}
