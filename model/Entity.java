package model;

/**
 * Base abstract domain entity providing identification, equality, and ordering.
 */
public abstract class Entity implements Comparable<Entity> {
    private static int counter = 0;
    private final int id;

    protected Entity() {
        this.id = ++counter;
    }

    protected Entity(int customId) {
        this.id = customId;
    }

    public int getId() {
        return id;
    }

    public static int count() {
        return counter;
    }

    public abstract void display();

    @Override
    public String toString() {
        return getClass().getSimpleName() + "#" + id;
    }

    @Override
    public boolean equals(Object o) {
        return o instanceof Entity e && e.id == id;
    }

    @Override
    public int hashCode() {
        return Integer.hashCode(id);
    }

    @Override
    public int compareTo(Entity o) {
        return Integer.compare(id, o.id);
    }
}
