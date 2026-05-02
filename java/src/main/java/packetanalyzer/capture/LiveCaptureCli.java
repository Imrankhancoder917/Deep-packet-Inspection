package packetanalyzer.capture;

import packetanalyzer.io.PcapWriter;
import packetanalyzer.model.RawPacket;
import packetanalyzer.net.PacketParser;
import org.pcap4j.packet.Packet;
import org.pcap4j.core.PcapNativeException;
import org.pcap4j.core.NotOpenException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.*;
import java.nio.ByteBuffer;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicLong;

/**
 * LiveCaptureCli - CLI for real-time packet capture from network interfaces.
 * 
 * Usage:
 * java -cp out packetanalyzer.capture.LiveCaptureCli \
 *   --interface eth0 \
 *   --filter "tcp port 443" \
 *   --packet-count 10000 \
 *   --output packets.pcap
 */
public class LiveCaptureCli {
    private static final Logger logger = LoggerFactory.getLogger(LiveCaptureCli.class);

    public static void main(String[] args) {
        try {
            Options opts = parseArgs(args);

            if (opts.listInterfaces) {
                listInterfaces();
                return;
            }

            if (opts.interfaceName == null) {
                opts.interfaceName = NetworkInterfaceManager.getDefaultInterface();
            }

            logger.info("Starting live capture on interface: {}", opts.interfaceName);
            logger.info("Filter: {}", opts.filter != null ? opts.filter : "(none)");
            logger.info("Output: {}", opts.outputFile != null ? opts.outputFile : "(no output)");

            startCapture(opts);
        } catch (Exception e) {
            logger.error("Error in live capture", e);
            System.exit(1);
        }
    }

    private static void startCapture(Options opts) throws Exception {
        BlockingQueue<Packet> packetQueue = new LinkedBlockingQueue<>(10000);
        AtomicLong packetCount = new AtomicLong(0);
        AtomicLong byteCount = new AtomicLong(0);

        // Create live capture
        LivePacketCapture capture = new LivePacketCapture(
                opts.interfaceName,
                packetQueue,
                65535,           // snapshot length
                1000,            // read timeout
                opts.filter      // packet filter
        );

        // Apply filter if specified
        if (opts.filter != null && !opts.filter.isEmpty()) {
            capture.setFilter(opts.filter);
        }

        // Create output writer if specified
        PcapWriter writer = null;
        if (opts.outputFile != null && !opts.outputFile.isEmpty()) {
            writer = new PcapWriter(opts.outputFile);
            logger.info("Writing packets to: {}", opts.outputFile);
        }

        // Processor thread
        Thread processorThread = new Thread(() -> {
            try {
                while (capture.isRunning() && packetCount.get() < opts.packetCount) {
                    Packet packet = packetQueue.poll(1, TimeUnit.SECONDS);
                    if (packet == null) continue;

                    byte[] data = packet.getRawData();
                    byteCount.addAndGet(data.length);
                    packetCount.incrementAndGet();

                    // Log packet info
                    if (packetCount.get() % 1000 == 0) {
                        logger.info("Captured {} packets, {} MB",
                                packetCount.get(),
                                byteCount.get() / 1_048_576L);
                    }

                    // Write to output
                    if (writer != null) {
                        try {
                            long timestampSec = System.currentTimeMillis() / 1000;
                            long timestampUsec = (System.currentTimeMillis() % 1000) * 1000;
                            writer.writePacket(data, (int) timestampSec, (int) timestampUsec, data.length);
                        } catch (IOException e) {
                            logger.error("Error writing packet", e);
                        }
                    }

                    if (packetCount.get() >= opts.packetCount && opts.packetCount > 0) {
                        break;
                    }
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                logger.info("Processor interrupted");
            } finally {
                if (writer != null) {
                    try {
                        writer.close();
                        logger.info("Closed output file");
                    } catch (IOException e) {
                        logger.error("Error closing output", e);
                    }
                }
            }
        });

        // Capture thread
        Thread captureThread = new Thread(() -> {
            try {
                capture.startCapture(opts.packetCount > 0 ? (int) opts.packetCount : -1);
            } catch (Exception e) {
                logger.error("Capture error", e);
            }
        });

        // Start threads
        processorThread.start();
        captureThread.start();

        // Wait for completion or user interrupt
        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            logger.info("Shutdown signal received");
            capture.stop();
        }));

        captureThread.join();
        processorThread.join();

        // Final stats
        long durationSeconds = 30; // Approximate
        logger.info("Capture complete:");
        logger.info("  Total packets: {}", packetCount.get());
        logger.info("  Total bytes: {} MB", byteCount.get() / 1_048_576L);
        logger.info("  Average rate: {} pps", packetCount.get() / Math.max(1, durationSeconds));

        capture.close();
    }

    private static void listInterfaces() throws PcapNativeException {
        System.out.println("Available network interfaces:");
        var interfaces = NetworkInterfaceManager.listInterfaces();
        for (String iface : interfaces) {
            String desc = NetworkInterfaceManager.getInterfaceDescription(iface);
            System.out.printf("  %-20s - %s%n", iface, desc != null ? desc : "(no description)");
        }
    }

    private static Options parseArgs(String[] args) {
        Options opts = new Options();

        for (int i = 0; i < args.length; i++) {
            switch (args[i]) {
                case "--interface":
                    opts.interfaceName = args[++i];
                    break;
                case "--filter":
                    opts.filter = args[++i];
                    break;
                case "--packet-count":
                    opts.packetCount = Long.parseLong(args[++i]);
                    break;
                case "--output":
                    opts.outputFile = args[++i];
                    break;
                case "--list-interfaces":
                    opts.listInterfaces = true;
                    break;
                case "-h":
                case "--help":
                    printHelp();
                    System.exit(0);
            }
        }

        return opts;
    }

    private static void printHelp() {
        System.out.println("""
                Live Packet Capture CLI
                
                Usage: java packetanalyzer.capture.LiveCaptureCli [options]
                
                Options:
                  --interface <name>       Network interface (default: auto-detect)
                  --filter <filter>        BPF filter (e.g., "tcp port 443")
                  --packet-count <n>       Number of packets to capture (0=infinite)
                  --output <file>          Write packets to PCAP file
                  --list-interfaces        List available interfaces
                  --help                   Show this help
                
                Examples:
                  java -cp out packetanalyzer.capture.LiveCaptureCli \\
                    --interface eth0 \\
                    --filter "tcp port 443" \\
                    --packet-count 10000 \\
                    --output packets.pcap
                
                  java -cp out packetanalyzer.capture.LiveCaptureCli --list-interfaces
                """);
    }

    static class Options {
        String interfaceName;
        String filter;
        long packetCount = 0;
        String outputFile;
        boolean listInterfaces;
    }
}
