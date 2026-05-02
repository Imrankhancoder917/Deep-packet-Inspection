package packetanalyzer.metrics;

import java.util.concurrent.atomic.AtomicLong;

/**
 * FlowMetrics - Per-flow statistics tracking.
 */
public class FlowMetrics {
    private final String flowKey;
    private final AtomicLong packetCount = new AtomicLong(0);
    private final AtomicLong byteCount = new AtomicLong(0);
    private final AtomicLong minPacketSize = new AtomicLong(Long.MAX_VALUE);
    private final AtomicLong maxPacketSize = new AtomicLong(0);
    private final AtomicLong peakPacketRate = new AtomicLong(0);
    private final long createdAtNanos = System.nanoTime();

    public FlowMetrics(String flowKey) {
        this.flowKey = flowKey;
    }

    public void recordPacket(long packetSize, long packetRate) {
        packetCount.incrementAndGet();
        byteCount.addAndGet(packetSize);

        // Update min/max
        long current = minPacketSize.get();
        while (packetSize < current && !minPacketSize.compareAndSet(current, packetSize)) {
            current = minPacketSize.get();
        }

        current = maxPacketSize.get();
        while (packetSize > current && !maxPacketSize.compareAndSet(current, packetSize)) {
            current = maxPacketSize.get();
        }

        // Update peak rate
        long peak = peakPacketRate.get();
        while (packetRate > peak && !peakPacketRate.compareAndSet(peak, packetRate)) {
            peak = peakPacketRate.get();
        }
    }

    public String getFlowKey() { return flowKey; }
    public long getPacketCount() { return packetCount.get(); }
    public long getByteCount() { return byteCount.get(); }
    public long getMinPacketSize() { 
        long min = minPacketSize.get();
        return min == Long.MAX_VALUE ? 0 : min;
    }
    public long getMaxPacketSize() { return maxPacketSize.get(); }
    public long getPeakPacketRate() { return peakPacketRate.get(); }
    public long getDurationSeconds() { 
        return (System.nanoTime() - createdAtNanos) / 1_000_000_000L;
    }

    public double getAvgPacketSize() {
        long count = packetCount.get();
        return count > 0 ? (double) byteCount.get() / count : 0;
    }

    @Override
    public String toString() {
        return String.format(
                "FlowMetrics{flow=%s, packets=%d, bytes=%d, " +
                "size_min=%d, size_max=%d, avg_size=%.1f, peak_rate=%d pps}",
                flowKey, packetCount.get(), byteCount.get(),
                getMinPacketSize(), getMaxPacketSize(), getAvgPacketSize(),
                peakPacketRate.get()
        );
    }
}
