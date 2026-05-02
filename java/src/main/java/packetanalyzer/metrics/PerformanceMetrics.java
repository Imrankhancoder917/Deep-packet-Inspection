package packetanalyzer.metrics;

/**
 * PerformanceMetrics - Snapshot of DPI engine performance metrics.
 */
public class PerformanceMetrics {
    private final long totalPackets;
    private final long totalBytes;
    private final long blockedPackets;
    private final long allowedPackets;
    private final double packetsPerSecond;
    private final double megabytesPerSecond;
    private final double avgLatencyMicros;
    private final long elapsedSeconds;

    public PerformanceMetrics(long totalPackets, long totalBytes, long blockedPackets,
                             long allowedPackets, double packetsPerSecond,
                             double megabytesPerSecond, double avgLatencyMicros,
                             long elapsedSeconds) {
        this.totalPackets = totalPackets;
        this.totalBytes = totalBytes;
        this.blockedPackets = blockedPackets;
        this.allowedPackets = allowedPackets;
        this.packetsPerSecond = packetsPerSecond;
        this.megabytesPerSecond = megabytesPerSecond;
        this.avgLatencyMicros = avgLatencyMicros;
        this.elapsedSeconds = elapsedSeconds;
    }

    public long getTotalPackets() { return totalPackets; }
    public long getTotalBytes() { return totalBytes; }
    public long getBlockedPackets() { return blockedPackets; }
    public long getAllowedPackets() { return allowedPackets; }
    public double getPacketsPerSecond() { return packetsPerSecond; }
    public double getMegabytesPerSecond() { return megabytesPerSecond; }
    public double getAvgLatencyMicros() { return avgLatencyMicros; }
    public long getElapsedSeconds() { return elapsedSeconds; }

    @Override
    public String toString() {
        return String.format(
                "PerformanceMetrics{" +
                "packets=%d, blocked=%d, allowed=%d, " +
                "pps=%.2f, throughput=%.2f MB/s, avg_latency=%.2f µs, elapsed=%ds}",
                totalPackets, blockedPackets, allowedPackets,
                packetsPerSecond, megabytesPerSecond, avgLatencyMicros, elapsedSeconds
        );
    }
}
