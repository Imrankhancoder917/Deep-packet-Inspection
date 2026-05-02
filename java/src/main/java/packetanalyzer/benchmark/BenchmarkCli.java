package packetanalyzer.benchmark;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * BenchmarkCli - CLI entry point for performance benchmarking.
 *
 * Usage:
 * java -cp out packetanalyzer.benchmark.BenchmarkCli \
 *   ../test_dpi.pcap \
 *   --output benchmark.json \
 *   --duration 30
 */
public class BenchmarkCli {
    private static final Logger logger = LoggerFactory.getLogger(BenchmarkCli.class);

    public static void main(String[] args) {
        try {
            Options opts = parseArgs(args);

            if (opts.pcapFile == null || opts.pcapFile.isEmpty()) {
                printHelp();
                System.exit(1);
            }

            logger.info("DPI Engine Benchmarking Tool");
            logger.info("PCAP file: {}", opts.pcapFile);
            logger.info("Duration per test: {} seconds", opts.durationSeconds);

            BenchmarkRunner benchmark = new BenchmarkRunner(opts.pcapFile, opts.durationSeconds);
            benchmark.runBenchmarks();
            benchmark.printSummary();

            // Export results
            if (opts.outputJson != null && !opts.outputJson.isEmpty()) {
                benchmark.exportToJson(opts.outputJson);
            }

            if (opts.outputCsv != null && !opts.outputCsv.isEmpty()) {
                benchmark.exportToCsv(opts.outputCsv);
            }

            logger.info("Benchmarking completed successfully");
        } catch (Exception e) {
            logger.error("Benchmark failed", e);
            e.printStackTrace();
            System.exit(1);
        }
    }

    private static Options parseArgs(String[] args) {
        Options opts = new Options();

        for (int i = 0; i < args.length; i++) {
            if (args[i].startsWith("-")) {
                switch (args[i]) {
                    case "--output":
                        opts.outputJson = args[++i];
                        break;
                    case "--output-csv":
                        opts.outputCsv = args[++i];
                        break;
                    case "--duration":
                        opts.durationSeconds = Integer.parseInt(args[++i]);
                        break;
                    case "-h":
                    case "--help":
                        printHelp();
                        System.exit(0);
                }
            } else if (opts.pcapFile == null) {
                opts.pcapFile = args[i];
            }
        }

        return opts;
    }

    private static void printHelp() {
        System.out.println("""
                DPI Engine Benchmarking Tool
                
                Usage: java packetanalyzer.benchmark.BenchmarkCli <pcap_file> [options]
                
                Options:
                  --output <file>         Output JSON results
                  --output-csv <file>     Output CSV results
                  --duration <seconds>    Duration per benchmark (default: 30)
                  --help                  Show this help
                
                Examples:
                  java -cp out packetanalyzer.benchmark.BenchmarkCli \\
                    ../test_dpi.pcap \\
                    --output benchmark.json \\
                    --duration 60
                
                  java -cp out packetanalyzer.benchmark.BenchmarkCli \\
                    ../test_dpi.pcap \\
                    --output benchmark.csv \\
                    --output-csv results.csv
                
                Results:
                  - Tests with thread counts: 1, 2, 4, 8, 16
                  - Reports: packets/sec, MB/s throughput, latency
                  - Calculates scalability across thread counts
                """);
    }

    static class Options {
        String pcapFile;
        String outputJson;
        String outputCsv;
        int durationSeconds = 30;
    }
}
