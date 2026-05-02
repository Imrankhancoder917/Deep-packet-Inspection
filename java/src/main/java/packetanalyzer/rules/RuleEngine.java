package packetanalyzer.rules;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.ArrayList;
import java.util.List;

/**
 * RuleEngine - Pattern matching and rule evaluation engine.
 * Uses simplified matching for domain, IP, port, and pattern rules.
 */
public class RuleEngine {
    private static final Logger logger = LoggerFactory.getLogger(RuleEngine.class);

    private final List<Rule> rules;

    public RuleEngine(List<Rule> rules) {
        this.rules = new ArrayList<>(rules);
    }

    /**
     * Evaluate a packet against all rules.
     * Returns the first matching rule's action, or ALLOW if no match.
     */
    public Rule.RuleAction evaluatePacket(String domain, String sourceIp, int destPort, String payload) {
        for (Rule rule : rules) {
            if (matchesRule(rule, domain, sourceIp, destPort, payload)) {
                logger.debug("Rule matched: {} -> {}", rule.getId(), rule.getAction());
                return rule.getAction();
            }
        }
        return Rule.RuleAction.ALLOW;
    }

    /**
     * Check if a packet matches a specific rule.
     */
    private boolean matchesRule(Rule rule, String domain, String sourceIp, int destPort, String payload) {
        switch (rule.getType()) {
            case DOMAIN:
                return domain != null && domain.toLowerCase().contains(rule.getValue().toLowerCase());

            case IP:
                return sourceIp != null && sourceIp.equalsIgnoreCase(rule.getValue());

            case PORT:
                try {
                    int port = Integer.parseInt(rule.getValue());
                    return destPort == port;
                } catch (NumberFormatException e) {
                    return false;
                }

            case PATTERN:
                return payload != null && payload.toLowerCase().contains(rule.getValue().toLowerCase());

            default:
                return false;
        }
    }

    /**
     * Add a rule to the engine.
     */
    public void addRule(Rule rule) {
        rules.add(rule);
        logger.debug("Added rule: {}", rule);
    }

    /**
     * Remove a rule by ID.
     */
    public boolean removeRule(String ruleId) {
        boolean removed = rules.removeIf(r -> r.getId().equals(ruleId));
        if (removed) {
            logger.debug("Removed rule: {}", ruleId);
        }
        return removed;
    }

    /**
     * Get all loaded rules.
     */
    public List<Rule> getRules() {
        return new ArrayList<>(rules);
    }

    /**
     * Get number of loaded rules.
     */
    public int getRuleCount() {
        return rules.size();
    }

    /**
     * Clear all rules.
     */
    public void clearRules() {
        rules.clear();
        logger.info("Cleared all rules");
    }
}
