package packetanalyzer.benchmark;

import packetanalyzer.dpi.DpiEngine;
import packetanalyzer.metrics.MetricsCollector;
import packetanalyzer.metrics.PerformanceMetrics;
import packetanalyzer.io.PcapReader;
import packetanalyzer.model.RawPacket;
import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.FileWriter;
import java.io.IOException;
import java.util.*;

/**
 * BenchmarkRunner - Performance benchmarking across different thread configurations.
 * Tests with 1, 2, 4, 8, 16 threads and reports metrics.
 */
public class BenchmarkRunner {
    private static final Logger logger = LoggerFactory.getLogger(BenchmarkRunner.class);

    private final String pcapFile;
    private final int[] threadCounts = {1, 2, 4, 8, 16};
    private final int durationSeconds;
    private final List<BenchmarkResult> results = new ArrayList<>();

    public BenchmarkRunner(String pcapFile, int durationSeconds) {
        this.pcapFile = pcapFile;
        this.durationSeconds = durationSeconds;
    }

    /**
     * Run benchmarks with different thread configurations.
     */
    public void runBenchmarks() throws Exception {
        logger.info("Starting benchmarks on file: {}", pcapFile);
        logger.info("Benchmarking thread counts: {}", Arrays.toString(threadCounts));

        for (int threads : threadCounts) {
            logger.info("Testing with {} threads...", threads);
            int lbs = Math.max(1, threads / 4);
            int fps = Math.max(1, threads / 2);

            BenchmarkResult result = runSingleBenchmark(lbs, fps);
            results.add(result);

            logger.info("  Result: {} pps, {} MB/s, {} µs latency",
                    String.format("%.0f", result.packetsPerSecond),
                    String.format("%.1f", result.throughputMbps),
                    String.format("%.2f", result.avgLatencyMicros));
        }

        logger.info("Benchmarks completed");
    }

    /**
     * Run a single benchmark with specific thread configuration.
     */
    private BenchmarkResult runSingleBenchmark(int loadBalancers, int fastPathWorkers) throws Exception {
        MetricsCollector metrics = new MetricsCollector();
        long startTime = System.nanoTime();

        // Create DPI engine
        DpiEngine engine = new DpiEngine(loadBalancers, fastPathWorkers, metrics);

        // Read packets from PCAP
        try (PcapReader reader = new PcapReader(pcapFile)) {
            int packetCount = 0;
            RawPacket packet;

            while ((packet = reader.readNextPacket()) != null) {
                long pktStartTime = System.nanoTime();

                // Process packet
                engine.processPacket(packet);

                long pktProcessTime = System.nanoTime() - pktStartTime;
                metrics.recordPacket(packet.getPayload().length, pktProcessTime, false);

                packetCount++;

                // Stop after duration (approximate)
                if (packetCount % 10000 == 0) {
                    long elapsedNanos = System.nanoTime() - startTime;
                    long elapsedSeconds = elapsedNanos / 1_000_000_000L;
                    if (elapsedSeconds >= durationSeconds && durationSeconds > 0) {
                        break;
                    }
                }
            }
        }

        long totalTime = System.nanoTime() - startTime;
        PerformanceMetrics perfMetrics = metrics.getMetrics();

        engine.shutdown();

        return new BenchmarkResult(
                loadBalancers + fastPathWorkers,
                perfMetrics.getPacketsPerSecond(),
                perfMetrics.getMegabytesPerSecond(),
                perfMetrics.getAvgLatencyMicros(),
                perfMetrics.getTotalPackets(),
                totalTime / 1_000_000_000L
        );
    }

    /**
     * Export results to JSON file.
     */
    public void exportToJson(String outputFile) throws IOException {
        Map<String, Object> output = new LinkedHashMap<>();
        output.put("timestamp", new Date().toString());
        output.put("pcap_file", pcapFile);
        output.put("benchmarks", results);

        Gson gson = new GsonBuilder().setPrettyPrinting().create();
        try (FileWriter writer = new FileWriter(outputFile)) {
            gson.toJson(output, writer);
        }

        logger.info("Results exported to: {}", outputFile);
    }

    /**
     * Export results to CSV file.
     */
    public void exportToCsv(String outputFile) throws IOException {
        try (FileWriter writer = new FileWriter(outputFile)) {
            writer.write("threads,packets_per_sec,throughput_mbps,avg_latency_micros,total_packets,elapsed_seconds\n");

            for (BenchmarkResult result : results) {
                writer.write(String.format(
                        "%d,%.2f,%.2f,%.4f,%d,%d%n",
                        result.threadCount,
                        result.packetsPerSecond,
                        result.throughputMbps,
                        result.avgLatencyMicros,
                        result.totalPackets,
                        result.elapsedSeconds
                ));
            }
        }

        logger.info("Results exported to: {}", outputFile);
    }

    /**
     * Print results summary.
     */
    public void printSummary() {
        System.out.println("\n" + "=".repeat(80));
        System.out.println("BENCHMARK RESULTS");
        System.out.println("=".repeat(80));
        System.out.printf("%-10s %-15s %-15s %-15s %-15s%n",
                "Threads", "Packets/sec", "Throughput", "Latency (µs)", "Total Packets");
        System.out.println("-".repeat(80));

        for (BenchmarkResult result : results) {
            System.out.printf("%-10d %-15.0f %-15.2f %-15.2f %-15d%n",
                    result.threadCount,
                    result.packetsPerSecond,
                    result.throughputMbps,
                    result.avgLatencyMicros,
                    result.totalPackets);
        }

        System.out.println("=".repeat(80));

        // Calculate scalability
        if (results.size() > 1) {
            double baseline = results.get(0).packetsPerSecond;
            double peak = results.stream().mapToDouble(r -> r.packetsPerSecond).max().orElse(0);
            double scalability = peak / baseline;

            System.out.printf("Scalability: %.2fx (from %.0f to %.0f pps)%n",
                    scalability, baseline, peak);
        }

        System.out.println();
    }

    public List<BenchmarkResult> getResults() {
        return new ArrayList<>(results);
    }

    /**
     * BenchmarkResult - Single benchmark run result.
     */
    public static class BenchmarkResult {
        public final int threadCount;
        public final double packetsPerSecond;
        public final double throughputMbps;
        public final double avgLatencyMicros;
        public final long totalPackets;
        public final long elapsedSeconds;

        public BenchmarkResult(int threadCount, double packetsPerSecond,
                              double throughputMbps, double avgLatencyMicros,
                              long totalPackets, long elapsedSeconds) {
            this.threadCount = threadCount;
            this.packetsPerSecond = packetsPerSecond;
            this.throughputMbps = throughputMbps;
            this.avgLatencyMicros = avgLatencyMicros;
            this.totalPackets = totalPackets;
            this.elapsedSeconds = elapsedSeconds;
        }
    }
}
