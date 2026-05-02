package packetanalyzer.anomaly;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

/**
 * AnomalyDetector - Statistical anomaly detection for flows.
 * Detects unusual packet rates, packet sizes, and traffic patterns.
 */
public class AnomalyDetector {
    private static final Logger logger = LoggerFactory.getLogger(AnomalyDetector.class);

    // Configuration
    private final double packetRateThreshold; // packets per second
    private final double packetSizeStdDevThreshold; // z-score threshold
    private final long windowSizeSeconds;

    // Per-flow tracking
    private final ConcurrentHashMap<String, AnomalyMetrics> flowMetrics;

    public AnomalyDetector(double packetRateThreshold, double packetSizeStdDevThreshold, long windowSizeSeconds) {
        this.packetRateThreshold = packetRateThreshold;
        this.packetSizeStdDevThreshold = packetSizeStdDevThreshold;
        this.windowSizeSeconds = windowSizeSeconds;
        this.flowMetrics = new ConcurrentHashMap<>();
    }

    /**
     * Check a packet for anomalies.
     * Returns a list of detected anomalies (empty if normal).
     */
    public List<String> checkPacket(String flowKey, long packetSize, long currentTimeNanos) {
        List<String> anomalies = new ArrayList<>();

        AnomalyMetrics metrics = flowMetrics.computeIfAbsent(flowKey, k -> new AnomalyMetrics());
        metrics.recordPacket(packetSize, currentTimeNanos);

        // Check packet rate
        if (metrics.getPacketRate() > packetRateThreshold) {
            String msg = String.format("High packet rate on flow %s: %.1f pps > %.1f pps",
                    flowKey, metrics.getPacketRate(), packetRateThreshold);
            anomalies.add(msg);
            logger.warn(msg);
        }

        // Check packet size anomaly (z-score)
        double zScore = metrics.getPacketSizeZScore();
        if (Math.abs(zScore) > packetSizeStdDevThreshold) {
            String msg = String.format("Abnormal packet size on flow %s: z-score=%.2f", flowKey, zScore);
            anomalies.add(msg);
            logger.warn(msg);
        }

        return anomalies;
    }

    /**
     * Get metrics for a specific flow.
     */
    public AnomalyMetrics getFlowMetrics(String flowKey) {
        return flowMetrics.get(flowKey);
    }

    /**
     * Get all flow anomaly metrics.
     */
    public Map<String, AnomalyMetrics> getAllFlowMetrics() {
        return new ConcurrentHashMap<>(flowMetrics);
    }

    /**
     * Clean up old flow metrics (older than 30 seconds).
     */
    public void cleanup() {
        long cutoffTimeNanos = System.nanoTime() - (30 * 1_000_000_000L);
        flowMetrics.values().removeIf(m -> m.getLastUpdatedNanos() < cutoffTimeNanos);
    }

    /**
     * Reset all metrics.
     */
    public void reset() {
        flowMetrics.clear();
    }
}
