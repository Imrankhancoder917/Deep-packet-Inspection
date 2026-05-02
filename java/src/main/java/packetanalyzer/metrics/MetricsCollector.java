package packetanalyzer.metrics;

import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.ConcurrentHashMap;
import java.util.Map;

/**
 * MetricsCollector - Thread-safe collection of performance metrics.
 * Tracks packets/sec, throughput, latency, and other statistics.
 */
public class MetricsCollector {
    private final AtomicLong totalPackets = new AtomicLong(0);
    private final AtomicLong totalBytes = new AtomicLong(0);
    private final AtomicLong blockedPackets = new AtomicLong(0);
    private final AtomicLong allowedPackets = new AtomicLong(0);
    private final AtomicLong startTimeNanos = new AtomicLong(0);
    private final AtomicLong totalProcessingTimeNanos = new AtomicLong(0);
    private final AtomicLong packetCount = new AtomicLong(0);

    // Per-flow metrics
    private final ConcurrentHashMap<String, FlowMetrics> flowMetrics = new ConcurrentHashMap<>();

    public MetricsCollector() {
        this.startTimeNanos.set(System.nanoTime());
    }

    /**
     * Record a packet being processed.
     */
    public void recordPacket(long packetSize, long processingTimeNanos, boolean blocked) {
        totalPackets.incrementAndGet();
        totalBytes.addAndGet(packetSize);
        totalProcessingTimeNanos.addAndGet(processingTimeNanos);
        packetCount.incrementAndGet();

        if (blocked) {
            blockedPackets.incrementAndGet();
        } else {
            allowedPackets.incrementAndGet();
        }
    }

    /**
     * Record metrics for a specific flow (5-tuple).
     */
    public void recordFlow(String flowKey, long packetSize, long packetRatePerSec) {
        flowMetrics.computeIfAbsent(flowKey, k -> new FlowMetrics(flowKey))
                .recordPacket(packetSize, packetRatePerSec);
    }

    /**
     * Get current performance snapshot.
     */
    public PerformanceMetrics getMetrics() {
        long elapsedNanos = System.nanoTime() - startTimeNanos.get();
        long elapsedSeconds = Math.max(1, elapsedNanos / 1_000_000_000L);

        long packets = totalPackets.get();
        long bytes = totalBytes.get();
        long processingNanos = totalProcessingTimeNanos.get();

        double packetsPerSecond = packets / (double) elapsedSeconds;
        double megabytesPerSecond = (bytes / 1_048_576.0) / elapsedSeconds;
        double avgLatencyMicros = packets > 0 ? (processingNanos / 1000.0) / packets : 0;

        return new PerformanceMetrics(
                packets,
                bytes,
                blockedPackets.get(),
                allowedPackets.get(),
                packetsPerSecond,
                megabytesPerSecond,
                avgLatencyMicros,
                elapsedSeconds
        );
    }

    /**
     * Get all flow metrics.
     */
    public Map<String, FlowMetrics> getFlowMetrics() {
        return new ConcurrentHashMap<>(flowMetrics);
    }

    /**
     * Reset all metrics.
     */
    public void reset() {
        totalPackets.set(0);
        totalBytes.set(0);
        blockedPackets.set(0);
        allowedPackets.set(0);
        totalProcessingTimeNanos.set(0);
        packetCount.set(0);
        startTimeNanos.set(System.nanoTime());
        flowMetrics.clear();
    }

    // Getters for individual counters
    public long getTotalPackets() { return totalPackets.get(); }
    public long getTotalBytes() { return totalBytes.get(); }
    public long getBlockedPackets() { return blockedPackets.get(); }
    public long getAllowedPackets() { return allowedPackets.get(); }
}
