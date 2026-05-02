package packetanalyzer.api;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import packetanalyzer.metrics.MetricsCollector;
import packetanalyzer.metrics.PerformanceMetrics;

import java.util.HashMap;
import java.util.Map;

/**
 * DPIMetricsController - REST API endpoints for real-time DPI metrics and statistics.
 * Provides endpoints for dashboard consumption.
 */
@RestController
@RequestMapping("/api/metrics")
@CrossOrigin(origins = "*")
public class DPIMetricsController {

    @Autowired
    private MetricsCollector metricsCollector;

    /**
     * GET /api/metrics/current - Get current performance metrics
     */
    @GetMapping("/current")
    public ResponseEntity<Map<String, Object>> getCurrentMetrics() {
        try {
            PerformanceMetrics metrics = metricsCollector.getMetrics();
            
            Map<String, Object> response = new HashMap<>();
            response.put("timestamp", System.currentTimeMillis());
            response.put("totalPackets", metrics.getTotalPackets());
            response.put("totalBytes", metrics.getTotalBytes());
            response.put("blockedPackets", metrics.getBlockedPackets());
            response.put("allowedPackets", metrics.getAllowedPackets());
            response.put("packetsPerSecond", String.format("%.2f", metrics.getPacketsPerSecond()));
            response.put("throughputMbps", String.format("%.2f", metrics.getMegabytesPerSecond()));
            response.put("averageLatencyMicros", String.format("%.2f", metrics.getAvgLatencyMicros()));
            response.put("elapsedSeconds", metrics.getElapsedSeconds());
            response.put("blockRate", String.format("%.2f%%", 
                    (metrics.getBlockedPackets() * 100.0 / Math.max(1, metrics.getTotalPackets()))));

            return ResponseEntity.ok(response);
        } catch (Exception e) {
            return ResponseEntity.internalServerError().body(Map.of("error", e.getMessage()));
        }
    }

    /**
     * GET /api/metrics/summary - Get summary statistics
     */
    @GetMapping("/summary")
    public ResponseEntity<Map<String, Object>> getSummary() {
        try {
            PerformanceMetrics metrics = metricsCollector.getMetrics();
            
            Map<String, Object> summary = new HashMap<>();
            summary.put("status", "running");
            summary.put("totalPackets", metrics.getTotalPackets());
            summary.put("blockedPackets", metrics.getBlockedPackets());
            summary.put("allowedPackets", metrics.getAllowedPackets());
            summary.put("currentThroughputMbps", String.format("%.2f", metrics.getMegabytesPerSecond()));
            summary.put("averageLatencyMs", String.format("%.3f", metrics.getAvgLatencyMicros() / 1000.0));

            return ResponseEntity.ok(summary);
        } catch (Exception e) {
            return ResponseEntity.internalServerError().body(Map.of("error", e.getMessage()));
        }
    }

    /**
     * GET /api/metrics/flows - Get per-flow statistics
     */
    @GetMapping("/flows")
    public ResponseEntity<Map<String, Object>> getFlowMetrics() {
        try {
            Map<String, Object> response = new HashMap<>();
            response.put("flowMetrics", metricsCollector.getFlowMetrics());
            response.put("totalFlows", metricsCollector.getFlowMetrics().size());

            return ResponseEntity.ok(response);
        } catch (Exception e) {
            return ResponseEntity.internalServerError().body(Map.of("error", e.getMessage()));
        }
    }

    /**
     * POST /api/metrics/reset - Reset metrics counters
     */
    @PostMapping("/reset")
    public ResponseEntity<Map<String, String>> resetMetrics() {
        try {
            metricsCollector.reset();
            return ResponseEntity.ok(Map.of("message", "Metrics reset successfully"));
        } catch (Exception e) {
            return ResponseEntity.internalServerError().body(Map.of("error", e.getMessage()));
        }
    }

    /**
     * GET /api/health - Health check endpoint
     */
    @GetMapping("/health")
    public ResponseEntity<Map<String, String>> health() {
        return ResponseEntity.ok(Map.of("status", "UP", "service", "DPI-Engine"));
    }
}
