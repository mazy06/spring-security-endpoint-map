package endpoints;

import java.util.*;

/** Who may call an address. @param roles what is asked for, empty when being signed in is enough */
record Access(Kind kind, List<String> roles, String by) {
    /** From the most open to the most closed. */
    enum Kind {
        OPEN("Ouvert à tous"), AUTHENTICATED("Connecté"), RESTRICTED("Droit exigé"), DENIED("Refusé");

        final String label;
        Kind(String label) { this.label = label; }
    }

    static Access open(String by) { return new Access(Kind.OPEN, List.of(), by); }
    static Access signedIn(String by) { return new Access(Kind.AUTHENTICATED, List.of(), by); }
    static Access roles(Collection<String> roles, String by) { return new Access(Kind.RESTRICTED, List.copyOf(new LinkedHashSet<>(roles)), by); }
    static Access denied(String by) { return new Access(Kind.DENIED, List.of(), by); }

    String label() { return kind == Kind.RESTRICTED && !roles.isEmpty() ? String.join(", ", roles) : kind.label; }

    /** Both checks must pass: the filter first, then the annotation. */
    Access and(Access other) {
        if (other == null) return this;
        // The shorter of two lists says more; when they differ, the annotation is the precise one.
        if (kind == Kind.RESTRICTED && other.kind == Kind.RESTRICTED) return other.roles.containsAll(roles) && !roles.containsAll(other.roles) ? this : other;
        return other.kind.compareTo(kind) > 0 ? other : this;
    }
}
