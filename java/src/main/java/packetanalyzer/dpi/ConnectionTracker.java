package packetanalyzer.dpi;

import packetanalyzer.model.AppType;
import packetanalyzer.model.FiveTuple;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

public final class ConnectionTracker {
    private final int fpId;
    private final int maxConnections;
    private final Map<FiveTuple, TrackedConnection> connections = new LinkedHashMap<>();

    private long totalSeen;
    private long classifiedCount;
    private long blockedCount;

    public ConnectionTracker(int fpId, int maxConnections) {
        this.fpId = fpId;
        this.maxConnections = maxConnections;
    }

    public synchronized Connection getOrCreateConnection(FiveTuple tuple) {
        TrackedConnection tracked = connections.get(tuple);
        if (tracked != null) {
            tracked.lastSeen = Instant.now();
            return tracked.connection;
        }

        if (connections.size() >= maxConnections) {
            evictOldest();
        }

        Connection connection = new Connection(tuple);
        tracked = new TrackedConnection(connection, Instant.now());
        connections.put(tuple, tracked);
        totalSeen++;
        return connection;
    }

    public synchronized Connection getConnection(FiveTuple tuple) {
        TrackedConnection tracked = connections.get(tuple);
        if (tracked != null) {
            tracked.lastSeen = Instant.now();
            return tracked.connection;
        }

        tracked = connections.get(tuple.reverse());
        if (tracked != null) {
            tracked.lastSeen = Instant.now();
            return tracked.connection;
        }

        return null;
    }

    public synchronized void updateConnection(Connection connection, long packetSize, boolean outbound) {
        if (connection == null) {
            return;
        }

        if (outbound) {
            connection.packetsOut++;
            connection.bytesOut += packetSize;
        } else {
            connection.packetsIn++;
            connection.bytesIn += packetSize;
        }
    }

    public synchronized void classifyConnection(Connection connection, AppType appType, String sni) {
        if (connection == null || connection.state == ConnectionState.CLASSIFIED) {
            return;
        }

        connection.appType = appType;
        connection.sni = sni == null ? "" : sni;
        connection.state = ConnectionState.CLASSIFIED;
        classifiedCount++;
    }

    public synchronized void blockConnection(Connection connection) {
        if (connection == null) {
            return;
        }

        connection.state = ConnectionState.BLOCKED;
        connection.action = PacketAction.DROP;
        blockedCount++;
    }

    public synchronized void closeConnection(FiveTuple tuple) {
        TrackedConnection tracked = connections.get(tuple);
        if (tracked != null) {
            tracked.connection.state = ConnectionState.CLOSED;
        }
    }

    public synchronized int cleanupStale(Duration timeout) {
        Instant now = Instant.now();
        List<FiveTuple> toRemove = new ArrayList<>();
        for (Map.Entry<FiveTuple, TrackedConnection> entry : connections.entrySet()) {
            Duration age = Duration.between(entry.getValue().lastSeen, now);
            if (age.compareTo(timeout) > 0 || entry.getValue().connection.state == ConnectionState.CLOSED) {
                toRemove.add(entry.getKey());
            }
        }

        for (FiveTuple tuple : toRemove) {
            connections.remove(tuple);
        }

        return toRemove.size();
    }

    public synchronized long getActiveCount() {
        return connections.size();
    }

    public synchronized TrackerStats getStats() {
        return new TrackerStats(connections.size(), totalSeen, classifiedCount, blockedCount);
    }

    public int getFpId() {
        return fpId;
    }

    private void evictOldest() {
        FiveTuple oldestKey = connections.entrySet().stream()
                .min(Comparator.comparing(entry -> entry.getValue().lastSeen))
                .map(Map.Entry::getKey)
                .orElse(null);
        if (oldestKey != null) {
            connections.remove(oldestKey);
        }
    }

    private static final class TrackedConnection {
        private final Connection connection;
        private Instant lastSeen;

        private TrackedConnection(Connection connection, Instant lastSeen) {
            this.connection = connection;
            this.lastSeen = lastSeen;
        }
    }

    public record TrackerStats(long activeConnections, long totalConnectionsSeen, long classifiedConnections, long blockedConnections) {
    }
}
