package endpoints;

import java.util.List;

/** One problem: what it is, the path that leads to it, why it matters and what to write instead. */
public record Finding(String rule, Severity severity, String title, String file, int line, String where, String why, String fix, String code, List<Step> steps) {
    public enum Severity {
        HIGH("Élevé"), MEDIUM("Moyen"), LOW("Faible");

        public final String label;
        Severity(String label) { this.label = label; }
    }

    /** A box of the picture. @param inside where the request is let through; @param bad where it goes wrong */
    public record Step(String label, String note, boolean inside, boolean bad) {}
}
