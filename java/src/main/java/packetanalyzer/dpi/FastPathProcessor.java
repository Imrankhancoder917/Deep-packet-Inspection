package packetanalyzer.dpi;

import packetanalyzer.model.AppType;
import packetanalyzer.model.FiveTuple;
import packetanalyzer.model.ParsedPacket;
import packetanalyzer.net.PacketParser;
import packetanalyzer.net.SniExtractor;

import java.time.Duration;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.BiConsumer;

public final class FastPathProcessor implements Runnable {
    public record FPStats(long packetsProcessed, long packetsForwarded, long packetsDropped, long connectionsTracked, long sniExtractions, long classificationHits) {
    }

    private final int fpId;
    private final BlockingQueue<PacketJob> inputQueue;
    private final ConnectionTracker connTracker;
    private final RuleManager ruleManager;
    private final BiConsumer<PacketJob, PacketAction> outputCallback;
    private final AtomicBoolean running = new AtomicBoolean(false);

    private long packetsProcessed;
    private long packetsForwarded;
    private long packetsDropped;
    private long sniExtractions;
    private long classificationHits;
    private Thread thread;

    public FastPathProcessor(int fpId, int queueSize, RuleManager ruleManager, BiConsumer<PacketJob, PacketAction> outputCallback) {
        this.fpId = fpId;
        this.inputQueue = new LinkedBlockingQueue<>(queueSize);
        this.connTracker = new ConnectionTracker(fpId, 100000);
        this.ruleManager = ruleManager;
        this.outputCallback = outputCallback;
    }

    public BlockingQueue<PacketJob> getInputQueue() {
        return inputQueue;
    }

    public ConnectionTracker getConnectionTracker() {
        return connTracker;
    }

    public void start() {
        if (running.compareAndSet(false, true)) {
            thread = new Thread(this, "FP-" + fpId);
            thread.start();
            System.out.println("[FP" + fpId + "] Started");
        }
    }

    public void stop() {
        running.set(false);
        if (thread != null) {
            thread.interrupt();
            try {
                thread.join();
            } catch (InterruptedException interruptedException) {
                Thread.currentThread().interrupt();
            }
        }
        System.out.println("[FP" + fpId + "] Stopped (processed " + packetsProcessed + " packets)");
    }

    @Override
    public void run() {
        while (running.get() || !inputQueue.isEmpty()) {
            try {
                PacketJob job = inputQueue.poll(100, TimeUnit.MILLISECONDS);
                if (job == null) {
                    connTracker.cleanupStale(Duration.ofSeconds(300));
                    continue;
                }

                if (job.packetId() < 0) {
                    break;
                }

                packetsProcessed++;
                PacketAction action = processPacket(job);
                if (outputCallback != null) {
                    outputCallback.accept(job, action);
                }

                if (action == PacketAction.DROP) {
                    packetsDropped++;
                } else {
                    packetsForwarded++;
                }
            } catch (InterruptedException interruptedException) {
                Thread.currentThread().interrupt();
                break;
            }
        }
    }

    public FPStats getStats() {
        return new FPStats(packetsProcessed, packetsForwarded, packetsDropped, connTracker.getActiveCount(), sniExtractions, classificationHits);
    }

    private PacketAction processPacket(PacketJob job) {
        Connection connection = connTracker.getOrCreateConnection(job.tuple());
        if (connection == null) {
            return PacketAction.FORWARD;
        }

        connTracker.updateConnection(connection, job.rawPacket().data().length, true);
        updateTcpState(connection, job.parsedPacket().tcpFlags);

        if (connection.state == ConnectionState.BLOCKED) {
            return PacketAction.DROP;
        }

        AppType appType = classify(job.parsedPacket());
        String sni = extractSni(job.parsedPacket());
        if (sni != null) {
            sniExtractions++;
            AppType fromSni = AppType.fromSni(sni);
            if (fromSni != AppType.UNKNOWN) {
                appType = fromSni;
                classificationHits++;
            }
        }

        connTracker.classifyConnection(connection, appType, sni);
        if (ruleManager.isBlocked(job.parsedPacket().sourceIp, appType, sni)) {
            connTracker.blockConnection(connection);
            return PacketAction.DROP;
        }

        return PacketAction.FORWARD;
    }

    private AppType classify(ParsedPacket packet) {
        if (packet.hasTcp && (packet.sourcePort == 80 || packet.destinationPort == 80)) {
            return AppType.HTTP;
        }
        if (packet.hasUdp && (packet.sourcePort == 53 || packet.destinationPort == 53)) {
            return AppType.DNS;
        }
        if (packet.hasTcp && (packet.sourcePort == 443 || packet.destinationPort == 443)) {
            return AppType.TLS;
        }
        if (packet.hasUdp && (packet.sourcePort == 443 || packet.destinationPort == 443)) {
            return AppType.QUIC;
        }
        return AppType.UNKNOWN;
    }

    private String extractSni(ParsedPacket packet) {
        if (!packet.hasTcp || packet.payloadLength <= 0) {
            return null;
        }

        if (packet.sourcePort != 443 && packet.destinationPort != 443 && packet.sourcePort != 8443 && packet.destinationPort != 8443) {
            return null;
        }

        return SniExtractor.extract(packet.packetData, packet.payloadOffset, packet.payloadLength);
    }

    private void updateTcpState(Connection connection, int tcpFlags) {
        if ((tcpFlags & 0x02) != 0) {
            connection.synSeen = true;
        }
        if ((tcpFlags & 0x10) != 0 && connection.synSeen) {
            connection.synAckSeen = true;
        }
        if ((tcpFlags & 0x01) != 0) {
            connection.finSeen = true;
        }

        if (connection.synSeen && connection.synAckSeen) {
            connection.state = ConnectionState.ESTABLISHED;
        }
        if (connection.finSeen) {
            connection.state = ConnectionState.CLOSED;
        }
    }
}
