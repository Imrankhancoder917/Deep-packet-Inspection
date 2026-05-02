package packetanalyzer.dpi;

import packetanalyzer.io.PcapReader;
import packetanalyzer.io.PcapWriter;
import packetanalyzer.model.AppType;
import packetanalyzer.model.FiveTuple;
import packetanalyzer.model.ParsedPacket;
import packetanalyzer.model.PcapGlobalHeader;
import packetanalyzer.model.RawPacket;
import packetanalyzer.net.PacketParser;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.BiConsumer;

public final class DpiEngine {
    public static final class Config {
        public int numLoadBalancers = 2;
        public int fpsPerLb = 2;
        public int queueSize = 10000;
        public String rulesFile = "";
        public boolean verbose;
    }

    private final Config config;
    private final RuleManager ruleManager = new RuleManager();
    private final AtomicBoolean running = new AtomicBoolean(false);
    private final AtomicBoolean processingComplete = new AtomicBoolean(false);
    private boolean initialized;

    private final List<LoadBalancer> loadBalancers = new ArrayList<>();
    private final List<FastPathProcessor> fastPaths = new ArrayList<>();

    private PcapWriter outputWriter;
    private PcapGlobalHeader outputHeader;
    private long totalPackets;
    private long parseErrors;
    private long forwardedPackets;
    private long droppedPackets;

    public DpiEngine(Config config) {
        this.config = config;
    }

    public boolean initialize() {
        if (initialized) {
            return true;
        }

        try {
            int totalFps = config.numLoadBalancers * config.fpsPerLb;
            BiConsumer<PacketJob, PacketAction> outputCallback = this::handleOutput;

            for (int i = 0; i < totalFps; i++) {
                fastPaths.add(new FastPathProcessor(i, config.queueSize, ruleManager, outputCallback));
            }

            for (int lbId = 0; lbId < config.numLoadBalancers; lbId++) {
                int fpStart = lbId * config.fpsPerLb;
                List<BlockingQueue<PacketJob>> queues = new ArrayList<>();
                for (int fp = fpStart; fp < fpStart + config.fpsPerLb; fp++) {
                    queues.add(fastPaths.get(fp).getInputQueue());
                }
                loadBalancers.add(new LoadBalancer(lbId, fpStart, config.fpsPerLb, config.queueSize, queues));
            }

            if (!config.rulesFile.isBlank()) {
                loadRules(config.rulesFile);
            }

            System.out.println("[DPIEngine] Initialized successfully");
            initialized = true;
            return true;
        } catch (RuntimeException ex) {
            System.err.println("[DPIEngine] Initialization failed: " + ex.getMessage());
            return false;
        }
    }

    public void start() {
        if (running.compareAndSet(false, true)) {
            fastPaths.forEach(FastPathProcessor::start);
            loadBalancers.forEach(LoadBalancer::start);
            System.out.println("[DPIEngine] All threads started");
        }
    }

    public void stop() {
        if (running.compareAndSet(true, false)) {
            loadBalancers.forEach(LoadBalancer::stop);
            fastPaths.forEach(FastPathProcessor::stop);
            if (outputWriter != null) {
                outputWriter.close();
                outputWriter = null;
            }
            System.out.println("[DPIEngine] All threads stopped");
        }
    }

    public boolean processFile(String inputFile, String outputFile) {
        System.out.println("\n[DPIEngine] Processing: " + inputFile);
        System.out.println("[DPIEngine] Output to:  " + outputFile + "\n");

        if (!initialize()) {
            return false;
        }

        try (PcapReader reader = new PcapReader()) {
            if (!reader.open(inputFile)) {
                return false;
            }

            outputWriter = new PcapWriter();
            if (!outputWriter.open(outputFile, reader.globalHeader())) {
                return false;
            }
            outputHeader = reader.globalHeader();

            start();
            readerThread(reader);
            finishProcessing();

            System.out.println(generateReport());
            System.out.print(generateClassificationReport());
            return true;
        } finally {
            stop();
        }
    }

    public void blockIp(String ip) {
        ruleManager.blockIp(ip);
    }

    public void unblockIp(String ip) {
        System.err.println("[DPIEngine] Unblock IP is not supported in this Java port yet: " + ip);
    }

    public void blockApp(AppType app) {
        ruleManager.blockApp(app.displayName());
    }

    public void blockApp(String appName) {
        ruleManager.blockApp(appName);
    }

    public void unblockApp(AppType app) {
        System.err.println("[DPIEngine] Unblock app is not supported in this Java port yet: " + app);
    }

    public void unblockApp(String appName) {
        System.err.println("[DPIEngine] Unblock app is not supported in this Java port yet: " + appName);
    }

    public void blockDomain(String domain) {
        ruleManager.blockDomain(domain);
    }

    public void unblockDomain(String domain) {
        System.err.println("[DPIEngine] Unblock domain is not supported in this Java port yet: " + domain);
    }

    public boolean loadRules(String filename) {
        Path path = Path.of(filename);
        if (!Files.exists(path)) {
            System.err.println("[DPIEngine] Rules file not found: " + filename);
            return false;
        }

        try {
            for (String line : Files.readAllLines(path)) {
                String trimmed = line.trim();
                if (trimmed.isEmpty() || trimmed.startsWith("#")) {
                    continue;
                }

                String[] parts = trimmed.split("\\s+", 2);
                if (parts.length != 2) {
                    continue;
                }

                switch (parts[0].toLowerCase()) {
                    case "ip" -> ruleManager.blockIp(parts[1]);
                    case "app" -> ruleManager.blockApp(parts[1]);
                    case "domain" -> ruleManager.blockDomain(parts[1]);
                    default -> {
                    }
                }
            }
            return true;
        } catch (IOException ex) {
            System.err.println("[DPIEngine] Could not load rules: " + ex.getMessage());
            return false;
        }
    }

    public boolean saveRules(String filename) {
        try {
            Files.writeString(Path.of(filename), "# Rule saving is not yet implemented in this Java port\n");
            return true;
        } catch (IOException ex) {
            System.err.println("[DPIEngine] Could not save rules: " + ex.getMessage());
            return false;
        }
    }

    public String generateReport() {
        StringBuilder builder = new StringBuilder();
        builder.append("\n[DPIEngine] Report\n");
        builder.append("  Total packets:    ").append(totalPackets).append('\n');
        builder.append("  Parse errors:     ").append(parseErrors).append('\n');
        builder.append("  Forwarded:        ").append(forwardedPackets).append('\n');
        builder.append("  Dropped:          ").append(droppedPackets).append('\n');
        return builder.toString();
    }

    public String generateClassificationReport() {
        long tls = 0;
        long http = 0;
        long dns = 0;
        for (FastPathProcessor fp : fastPaths) {
            FastPathProcessor.FPStats stats = fp.getStats();
            tls += stats.classificationHits();
            dns += stats.connectionsTracked();
            http += stats.sniExtractions();
        }

        return "[DPIEngine] Classification\n  SNI hits: " + tls + "\n  Active connections snapshot: " + dns + "\n  SNI extractions: " + http + "\n";
    }

    public RuleManager getRuleManager() {
        return ruleManager;
    }

    public Config getConfig() {
        return config;
    }

    public boolean isRunning() {
        return running.get();
    }

    private void readerThread(PcapReader reader) {
        RawPacket rawPacket;
        long packetId = 0;

        while ((rawPacket = reader.readNextPacket()) != null) {
            ParsedPacket parsedPacket = PacketParser.parse(rawPacket);
            if (parsedPacket == null || !parsedPacket.hasIp || (!parsedPacket.hasTcp && !parsedPacket.hasUdp)) {
                parseErrors++;
                continue;
            }

            PacketJob job = createPacketJob(rawPacket, parsedPacket, packetId++);
            totalPackets++;
            int lbIndex = Math.floorMod(job.tuple().hashCode(), loadBalancers.size());
            try {
                loadBalancers.get(lbIndex).getInputQueue().put(job);
            } catch (InterruptedException interruptedException) {
                Thread.currentThread().interrupt();
                break;
            }
        }

        PacketJob poison = new PacketJob(-1, null, null, null);
        for (LoadBalancer lb : loadBalancers) {
            lb.getInputQueue().offer(poison);
        }
    }

    private void finishProcessing() {
        try {
            Thread.sleep(250);
        } catch (InterruptedException interruptedException) {
            Thread.currentThread().interrupt();
        }
    }

    private void handleOutput(PacketJob job, PacketAction action) {
        if (action != PacketAction.FORWARD || outputWriter == null || job == null || job.rawPacket() == null) {
            if (action == PacketAction.DROP) {
                droppedPackets++;
            }
            return;
        }

        synchronized (outputWriter) {
            outputWriter.writePacket(job.rawPacket());
        }
        forwardedPackets++;
    }

    private PacketJob createPacketJob(RawPacket raw, ParsedPacket parsed, long packetId) {
        FiveTuple tuple = new FiveTuple(ipToLong(parsed.sourceIp), ipToLong(parsed.destinationIp), parsed.sourcePort, parsed.destinationPort, parsed.protocol);
        return new PacketJob(packetId, raw, parsed, tuple);
    }

    private static long ipToLong(String ip) {
        String[] parts = ip.split("\\.");
        if (parts.length != 4) {
            return 0;
        }

        long result = 0;
        for (int i = 0; i < 4; i++) {
            result |= (Long.parseLong(parts[i]) & 0xffL) << (8 * i);
        }
        return result;
    }
}
