package packetanalyzer.anomaly;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * AnomalyMetrics - Per-flow anomaly metrics tracking.
 */
public class AnomalyMetrics {
    private final List<Long> packetSizes = Collections.synchronizedList(new ArrayList<>());
    private final List<Long> packetTimestamps = Collections.synchronizedList(new ArrayList<>());
    private long lastUpdatedNanos;

    public AnomalyMetrics() {
        this.lastUpdatedNanos = System.nanoTime();
    }

    /**
     * Record a packet.
     */
    public void recordPacket(long packetSize, long timeNanos) {
        packetSizes.add(packetSize);
        packetTimestamps.add(timeNanos);
        this.lastUpdatedNanos = timeNanos;

        // Keep only the last 1000 packets for windowed analysis
        if (packetSizes.size() > 1000) {
            packetSizes.remove(0);
            packetTimestamps.remove(0);
        }
    }

    /**
     * Calculate packet rate (packets per second).
     */
    public double getPacketRate() {
        if (packetTimestamps.size() < 2) {
            return 0;
        }

        long firstTimestamp = packetTimestamps.get(0);
        long lastTimestamp = packetTimestamps.get(packetTimestamps.size() - 1);
        long durationNanos = lastTimestamp - firstTimestamp;

        if (durationNanos <= 0) {
            return 0;
        }

        long packetCount = packetTimestamps.size();
        return (packetCount / (double) durationNanos) * 1_000_000_000L;
    }

    /**
     * Calculate average packet size.
     */
    public double getAvgPacketSize() {
        if (packetSizes.isEmpty()) {
            return 0;
        }

        long sum = packetSizes.stream().mapToLong(Long::longValue).sum();
        return sum / (double) packetSizes.size();
    }

    /**
     * Calculate standard deviation of packet sizes.
     */
    public double getPacketSizeStdDev() {
        if (packetSizes.size() < 2) {
            return 0;
        }

        double avg = getAvgPacketSize();
        double sumSquaredDiff = packetSizes.stream()
                .mapToDouble(size -> Math.pow(size - avg, 2))
                .sum();

        return Math.sqrt(sumSquaredDiff / packetSizes.size());
    }

    /**
     * Calculate z-score for the last packet size.
     */
    public double getPacketSizeZScore() {
        if (packetSizes.isEmpty() || packetSizes.size() < 2) {
            return 0;
        }

        double avg = getAvgPacketSize();
        double stdDev = getPacketSizeStdDev();

        if (stdDev == 0) {
            return 0;
        }

        long lastPacketSize = packetSizes.get(packetSizes.size() - 1);
        return (lastPacketSize - avg) / stdDev;
    }

    public long getLastUpdatedNanos() { return lastUpdatedNanos; }
    public int getPacketCount() { return packetSizes.size(); }
    public long getTotalBytes() { return packetSizes.stream().mapToLong(Long::longValue).sum(); }

    @Override
    public String toString() {
        return String.format(
                "AnomalyMetrics{packets=%d, bytes=%d, rate=%.1f pps, avg_size=%.1f, stddev=%.1f}",
                getPacketCount(), getTotalBytes(), getPacketRate(),
                getAvgPacketSize(), getPacketSizeStdDev()
        );
    }
}
