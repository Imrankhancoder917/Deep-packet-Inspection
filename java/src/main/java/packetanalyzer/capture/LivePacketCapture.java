package packetanalyzer.capture;

import org.pcap4j.core.*;
import org.pcap4j.packet.Packet;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.concurrent.BlockingQueue;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * LivePacketCapture - Real-time packet capture using Pcap4J.
 * Captures packets from a network interface and queues them for processing.
 */
public class LivePacketCapture {
    private static final Logger logger = LoggerFactory.getLogger(LivePacketCapture.class);

    private final PcapHandle pcapHandle;
    private final BlockingQueue<Packet> packetQueue;
    private final String interfaceName;
    private final int snapshotLength;
    private final int readTimeoutMillis;
    private final String packetFilter;
    private final AtomicBoolean running;

    public LivePacketCapture(String interfaceName, BlockingQueue<Packet> packetQueue,
                            int snapshotLength, int readTimeoutMillis, String packetFilter)
            throws PcapNativeException, NotOpenException {
        this.interfaceName = interfaceName;
        this.packetQueue = packetQueue;
        this.snapshotLength = snapshotLength;
        this.readTimeoutMillis = readTimeoutMillis;
        this.packetFilter = packetFilter;
        this.running = new AtomicBoolean(false);

        this.pcapHandle = Pcaps.openLive(interfaceName, snapshotLength,
                PcapHandle.BlockingMode.BLOCKING, readTimeoutMillis);
        logger.info("Opened interface: {} with snapshot length: {}", interfaceName, snapshotLength);
    }

    /**
     * Apply a packet filter (BPF syntax).
     * Example: "tcp port 443"
     */
    public void setFilter(String filter) throws PcapNativeException, NotOpenException {
        if (filter != null && !filter.isEmpty()) {
            pcapHandle.setFilter(filter, BpfProgram.BpfCompileMode.OPTIMIZE);
            logger.info("Applied packet filter: {}", filter);
        }
    }

    /**
     * Start capturing packets in a loop.
     * Packets are added to the BlockingQueue for processing.
     */
    public void startCapture(int packetCount) {
        running.set(true);
        logger.info("Starting packet capture on interface: {}", interfaceName);

        try {
            if (packetCount <= 0) {
                // Infinite capture
                pcapHandle.loop(-1, packet -> {
                    if (running.get()) {
                        try {
                            packetQueue.put(packet);
                        } catch (InterruptedException e) {
                            Thread.currentThread().interrupt();
                            running.set(false);
                        }
                    }
                });
            } else {
                // Capture specific number of packets
                pcapHandle.loop(packetCount, packet -> {
                    try {
                        packetQueue.put(packet);
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                    }
                });
            }
        } catch (PcapNativeException | InterruptedException e) {
            logger.error("Error during packet capture", e);
        } finally {
            running.set(false);
            logger.info("Packet capture stopped");
        }
    }

    /**
     * Stop capturing packets.
     */
    public void stop() {
        running.set(false);
        try {
            pcapHandle.breakLoop();
        } catch (NotOpenException e) {
            logger.warn("Failed to break loop", e);
        }
    }

    /**
     * Close the pcap handle.
     */
    public void close() {
        stop();
        if (pcapHandle != null && !pcapHandle.isClosed()) {
            pcapHandle.close();
            logger.info("Closed pcap handle for interface: {}", interfaceName);
        }
    }

    public boolean isRunning() {
        return running.get();
    }

    public String getInterfaceName() {
        return interfaceName;
    }
}
