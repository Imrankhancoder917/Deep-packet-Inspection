package packetanalyzer.dpi;

import packetanalyzer.model.AppType;

import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Set;

public final class RuleManager {
    private final Set<String> blockedIps = new LinkedHashSet<>();
    private final Set<AppType> blockedApps = new LinkedHashSet<>();
    private final Set<String> blockedDomains = new LinkedHashSet<>();

    public void blockIp(String ip) {
        if (ip == null || ip.isBlank()) {
            return;
        }
        blockedIps.add(normalizeIp(ip));
        System.out.println("[Rules] Blocked IP: " + ip);
    }

    public void blockApp(String app) {
        AppType type = AppType.fromUserValue(app);
        if (type == AppType.UNKNOWN) {
            System.err.println("[Rules] Unknown app: " + app);
            return;
        }

        blockedApps.add(type);
        System.out.println("[Rules] Blocked app: " + type.displayName());
    }

    public void blockDomain(String domain) {
        if (domain == null || domain.isBlank()) {
            return;
        }
        blockedDomains.add(domain.toLowerCase(Locale.ROOT));
        System.out.println("[Rules] Blocked domain: " + domain);
    }

    public boolean isBlocked(String sourceIp, AppType appType, String sni) {
        if (sourceIp != null && blockedIps.contains(normalizeIp(sourceIp))) {
            return true;
        }

        if (appType != null && blockedApps.contains(appType)) {
            return true;
        }

        if (sni != null) {
            String lower = sni.toLowerCase(Locale.ROOT);
            for (String domain : blockedDomains) {
                if (lower.contains(domain)) {
                    return true;
                }
            }
        }

        return false;
    }

    private static String normalizeIp(String ip) {
        return ip.trim();
    }
}
