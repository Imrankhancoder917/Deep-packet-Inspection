package packetanalyzer;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.context.annotation.Bean;
import packetanalyzer.metrics.MetricsCollector;

/**
 * DpiApplication - Spring Boot application for REST API and Dashboard.
 * Provides real-time metrics and statistics for the DPI engine.
 */
@SpringBootApplication
public class DpiApplication {

    public static void main(String[] args) {
        SpringApplication.run(DpiApplication.class, args);
    }

    /**
     * Bean: Shared metrics collector (singleton).
     */
    @Bean
    public MetricsCollector metricsCollector() {
        return new MetricsCollector();
    }
}
