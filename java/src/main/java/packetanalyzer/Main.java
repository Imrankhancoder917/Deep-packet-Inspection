package packetanalyzer;

import packetanalyzer.dpi.RuleManager;
import packetanalyzer.io.PcapReader;
import packetanalyzer.io.PcapWriter;
import packetanalyzer.model.AppType;
import packetanalyzer.model.ParsedPacket;
import packetanalyzer.model.RawPacket;
import packetanalyzer.net.PacketParser;
import packetanalyzer.net.SniExtractor;

import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;

public final class Main {
    private static final DateTimeFormatter TIME_FORMAT = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss");

    private Main() {
    }

    public static void main(String[] args) {
        System.out.println("====================================");
        System.out.println("     Packet Analyzer (Java)");
        System.out.println("====================================\n");

        if (args.length < 1 || args[0].startsWith("--")) {
            printUsage();
            System.exit(1);
        }

        String inputFile = args[0];
        String outputFile = null;
        Integer maxPackets = null;
        List<String> blockIps = new ArrayList<>();
        List<String> blockApps = new ArrayList<>();
        List<String> blockDomains = new ArrayList<>();

        for (int i = 1; i < args.length; i++) {
            String arg = args[i];
            switch (arg) {
                case "--output" -> outputFile = requireValue(args, ++i, "--output");
                case "--max-packets" -> maxPackets = Integer.parseInt(requireValue(args, ++i, "--max-packets"));
                case "--block-ip" -> blockIps.add(requireValue(args, ++i, "--block-ip"));
                case "--block-app" -> blockApps.add(requireValue(args, ++i, "--block-app"));
                case "--block-domain" -> blockDomains.add(requireValue(args, ++i, "--block-domain"));
                case "--help", "-h" -> {
                    printUsage();
                    return;
                }
                default -> {
                    System.err.println("Unknown argument: " + arg);
                    printUsage();
                    System.exit(1);
                }
            }
        }

        RuleManager rules = new RuleManager();
        for (String ip : blockIps) {
            rules.blockIp(ip);
        }
        for (String app : blockApps) {
            rules.blockApp(app);
        }
        for (String domain : blockDomains) {
            rules.blockDomain(domain);
        }

        int totalPackets = 0;
        int parseErrors = 0;
        int forwardedPackets = 0;
        int droppedPackets = 0;

        try (PcapReader reader = new PcapReader()) {
            if (!reader.open(inputFile)) {
                System.exit(1);
            }

            PcapWriter writer = null;
            try {
                if (outputFile != null) {
                    writer = new PcapWriter();
                    if (!writer.open(outputFile, reader.globalHeader())) {
                        System.exit(1);
                    }
                }

                RawPacket raw;
                while ((raw = reader.readNextPacket()) != null) {
                    totalPackets++;

                    ParsedPacket packet = PacketParser.parse(raw);
                    if (packet == null) {
                        System.err.println("Warning: Failed to parse packet #" + totalPackets);
                        parseErrors++;
                        continue;
                    }

                    AppType appType = classify(packet);
                    String sni = extractSni(packet);
                    if (sni != null) {
                        AppType fromSni = AppType.fromSni(sni);
                        if (fromSni != AppType.UNKNOWN) {
                            appType = fromSni;
                        }
                    }

                    boolean blocked = rules.isBlocked(packet.sourceIp, appType, sni);
                    printPacketSummary(packet, totalPackets, appType, sni, blocked);

                    if (blocked) {
                        droppedPackets++;
                    } else {
                        forwardedPackets++;
                        if (writer != null) {
                            writer.writePacket(raw);
                        }
                    }

                    if (maxPackets != null && totalPackets >= maxPackets) {
                        System.out.println("\n(Stopped after " + maxPackets + " packets)");
                        break;
                    }
                }
            } finally {
                if (writer != null) {
                    writer.close();
                }
            }
        }

        System.out.println("\n====================================");
        System.out.println("Summary:");
        System.out.println("  Total packets read:  " + totalPackets);
        System.out.println("  Parse errors:        " + parseErrors);
        System.out.println("  Forwarded packets:   " + forwardedPackets);
        System.out.println("  Dropped packets:     " + droppedPackets);
        System.out.println("====================================");
    }

    private static AppType classify(ParsedPacket packet) {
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

    private static String extractSni(ParsedPacket packet) {
        if (!packet.hasTcp || packet.payloadLength <= 0) {
            return null;
        }

        if (packet.sourcePort != 443 && packet.destinationPort != 443 && packet.sourcePort != 8443 && packet.destinationPort != 8443) {
            return null;
        }

        return SniExtractor.extract(packet.packetData, packet.payloadOffset, packet.payloadLength);
    }

    private static void printPacketSummary(ParsedPacket packet, int packetNumber, AppType appType, String sni, boolean blocked) {
        Instant timestamp = Instant.ofEpochSecond(packet.timestampSeconds, packet.timestampMicros * 1000L);
        String time = TIME_FORMAT.withZone(ZoneId.systemDefault()).format(timestamp);

        System.out.println("\n========== Packet #" + packetNumber + " ==========");
        System.out.println("Time: " + time + "." + String.format("%06d", packet.timestampMicros));

        System.out.println("\n[Ethernet]");
        System.out.println("  Source MAC:      " + packet.sourceMac);
        System.out.println("  Destination MAC: " + packet.destinationMac);
        System.out.printf("  EtherType:       0x%04x", packet.etherType);
        if (packet.etherType == PacketParser.ETHER_TYPE_IPV4) {
            System.out.print(" (IPv4)");
        } else if (packet.etherType == PacketParser.ETHER_TYPE_IPV6) {
            System.out.print(" (IPv6)");
        } else if (packet.etherType == PacketParser.ETHER_TYPE_ARP) {
            System.out.print(" (ARP)");
        }
        System.out.println();

        if (packet.hasIp) {
            System.out.println("\n[IPv" + packet.ipVersion + "]");
            System.out.println("  Source IP:      " + packet.sourceIp);
            System.out.println("  Destination IP: " + packet.destinationIp);
            System.out.println("  Protocol:       " + PacketParser.protocolToString(packet.protocol));
            System.out.println("  TTL:            " + packet.ttl);
        }

        if (packet.hasTcp) {
            System.out.println("\n[TCP]");
            System.out.println("  Source Port:      " + packet.sourcePort);
            System.out.println("  Destination Port: " + packet.destinationPort);
            System.out.println("  Sequence Number:  " + packet.sequenceNumber);
            System.out.println("  Ack Number:       " + packet.acknowledgementNumber);
            System.out.println("  Flags:            " + PacketParser.tcpFlagsToString(packet.tcpFlags));
        }

        if (packet.hasUdp) {
            System.out.println("\n[UDP]");
            System.out.println("  Source Port:      " + packet.sourcePort);
            System.out.println("  Destination Port: " + packet.destinationPort);
        }

        if (sni != null) {
            System.out.println("\n[SNI]");
            System.out.println("  Hostname:         " + sni);
        }

        System.out.println("\n[Classification]");
        System.out.println("  App Type:         " + appType);
        System.out.println("  Decision:         " + (blocked ? "DROP" : "FORWARD"));

        if (packet.payloadLength > 0) {
            System.out.println("\n[Payload]");
            System.out.println("  Length: " + packet.payloadLength + " bytes");
            System.out.print("  Preview: ");
            int previewLen = Math.min(packet.payloadLength, 32);
            for (int i = 0; i < previewLen; i++) {
                System.out.printf("%02x ", packet.packetData[packet.payloadOffset + i] & 0xff);
            }
            if (packet.payloadLength > 32) {
                System.out.print("...");
            }
            System.out.println();
        }
    }

    private static String requireValue(String[] args, int index, String option) {
        if (index >= args.length) {
            System.err.println("Missing value for " + option);
            System.exit(1);
        }
        return args[index];
    }

    private static void printUsage() {
        System.out.println("Usage: packetanalyzer.Main <pcap_file> [options]");
        System.out.println();
        System.out.println("Options:");
        System.out.println("  --output <file>       Write forwarded packets to a new PCAP file");
        System.out.println("  --max-packets <n>     Stop after displaying n packets");
        System.out.println("  --block-ip <ip>       Block packets from a source IP");
        System.out.println("  --block-app <app>     Block an application name");
        System.out.println("  --block-domain <dom>  Block domains containing a substring");
        System.out.println();
        System.out.println("Examples:");
        System.out.println("  java -cp out packetanalyzer.Main ../test_dpi.pcap --max-packets 5");
        System.out.println("  java -cp out packetanalyzer.Main ../test_dpi.pcap --output filtered.pcap --block-app YouTube");
    }
}
