package packetanalyzer.rules;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.BufferedReader;
import java.io.FileReader;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

/**
 * RuleParser - Loads and parses rules from external files.
 */
public class RuleParser {
    private static final Logger logger = LoggerFactory.getLogger(RuleParser.class);

    /**
     * Load rules from a file.
     * Format (one per line):
     * domain youtube.com block
     * ip 192.168.1.100 allow
     * port 443 allow
     */
    public static List<Rule> loadRulesFromFile(String filePath) throws IOException {
        List<Rule> rules = new ArrayList<>();
        int lineNumber = 0;

        try (BufferedReader reader = new BufferedReader(new FileReader(filePath))) {
            String line;
            while ((line = reader.readLine()) != null) {
                lineNumber++;
                try {
                    Rule rule = Rule.parseRule(line, lineNumber);
                    if (rule != null) {
                        rules.add(rule);
                        logger.debug("Loaded rule: {}", rule);
                    }
                } catch (IllegalArgumentException e) {
                    logger.warn("Skipping invalid rule at line {}: {}", lineNumber, e.getMessage());
                }
            }
        }

        logger.info("Loaded {} rules from {}", rules.size(), filePath);
        return rules;
    }

    /**
     * Load rules from embedded resource (default rules).
     */
    public static List<Rule> loadDefaultRules() {
        String resourcePath = "/rules/default_rules.txt";
        try {
            String content = new String(RuleParser.class.getResourceAsStream(resourcePath).readAllBytes());
            List<Rule> rules = new ArrayList<>();
            int lineNumber = 0;

            for (String line : content.split("\n")) {
                lineNumber++;
                try {
                    Rule rule = Rule.parseRule(line, lineNumber);
                    if (rule != null) {
                        rules.add(rule);
                    }
                } catch (IllegalArgumentException e) {
                    logger.warn("Skipping invalid default rule at line {}: {}", lineNumber, e.getMessage());
                }
            }

            logger.info("Loaded {} default rules", rules.size());
            return rules;
        } catch (Exception e) {
            logger.warn("Failed to load default rules: {}", e.getMessage());
            return new ArrayList<>();
        }
    }
}
