package packetanalyzer.rules;

/**
 * Rule - Represents a DPI rule for traffic classification and control.
 * Supports domain-based, IP-based, port-based, and pattern-based rules.
 */
public class Rule {
    public enum RuleType { DOMAIN, IP, PORT, PATTERN }
    public enum RuleAction { ALLOW, BLOCK, LOG }

    private final String id;
    private final RuleType type;
    private final String field;
    private final String value;
    private final RuleAction action;
    private final String description;

    public Rule(String id, RuleType type, String field, String value,
                RuleAction action, String description) {
        this.id = id;
        this.type = type;
        this.field = field;
        this.value = value;
        this.action = action;
        this.description = description;
    }

    public String getId() { return id; }
    public RuleType getType() { return type; }
    public String getField() { return field; }
    public String getValue() { return value; }
    public RuleAction getAction() { return action; }
    public String getDescription() { return description; }

    /**
     * Parse a rule from string format:
     * domain youtube.com block
     * ip 192.168.1.100 allow
     * port 8080 block
     * pattern "BitTorrent" block
     */
    public static Rule parseRule(String line, int lineNumber) {
        line = line.trim();

        // Skip comments and empty lines
        if (line.isEmpty() || line.startsWith("#")) {
            return null;
        }

        String[] parts = line.split("\\s+");
        if (parts.length < 3) {
            throw new IllegalArgumentException("Invalid rule at line " + lineNumber + ": " + line);
        }

        String typeStr = parts[0].toLowerCase();
        String field = parts[1];
        RuleAction action = RuleAction.valueOf(parts[2].toUpperCase());

        RuleType type = RuleType.valueOf(typeStr.toUpperCase());
        String id = typeStr + "_" + field + "_" + lineNumber;
        String description = line;

        return new Rule(id, type, field, field, action, description);
    }

    @Override
    public String toString() {
        return String.format("Rule{id=%s, type=%s, field=%s, value=%s, action=%s, desc=%s}",
                id, type, field, value, action, description);
    }
}
