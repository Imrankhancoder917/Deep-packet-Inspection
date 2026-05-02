package packetanalyzer.net;

import packetanalyzer.model.ParsedPacket;
import packetanalyzer.model.RawPacket;

public final class PacketParser {
    public static final int ETHER_TYPE_IPV4 = 0x0800;
    public static final int ETHER_TYPE_IPV6 = 0x86dd;
    public static final int ETHER_TYPE_ARP = 0x0806;

    public static final int PROTOCOL_ICMP = 1;
    public static final int PROTOCOL_TCP = 6;
    public static final int PROTOCOL_UDP = 17;

    private static final int MIN_ETH_HEADER = 14;
    private static final int MIN_IPV4_HEADER = 20;
    private static final int MIN_TCP_HEADER = 20;
    private static final int MIN_UDP_HEADER = 8;

    private PacketParser() {
    }

    public static ParsedPacket parse(RawPacket raw) {
        byte[] data = raw.data();
        if (data.length < MIN_ETH_HEADER) {
            return null;
        }

        ParsedPacket parsed = new ParsedPacket();
        parsed.timestampSeconds = raw.header().timestampSeconds();
        parsed.timestampMicros = raw.header().timestampMicros();
        parsed.packetData = data;
        parsed.sourceMac = macToString(data, 6);
        parsed.destinationMac = macToString(data, 0);
        parsed.etherType = readU16BE(data, 12);

        int offset = MIN_ETH_HEADER;

        if (parsed.etherType == ETHER_TYPE_IPV4) {
            if (data.length < offset + MIN_IPV4_HEADER) {
                return null;
            }

            int versionIhl = u8(data, offset);
            parsed.ipVersion = (versionIhl >> 4) & 0x0f;
            int ihl = versionIhl & 0x0f;
            if (parsed.ipVersion != 4) {
                return null;
            }

            int ipHeaderLength = ihl * 4;
            if (ipHeaderLength < MIN_IPV4_HEADER || data.length < offset + ipHeaderLength) {
                return null;
            }

            parsed.ttl = u8(data, offset + 8);
            parsed.protocol = u8(data, offset + 9);
            parsed.sourceIp = ipToString(data, offset + 12);
            parsed.destinationIp = ipToString(data, offset + 16);
            parsed.hasIp = true;
            offset += ipHeaderLength;

            if (parsed.protocol == PROTOCOL_TCP) {
                if (data.length < offset + MIN_TCP_HEADER) {
                    return null;
                }

                parsed.sourcePort = readU16BE(data, offset);
                parsed.destinationPort = readU16BE(data, offset + 2);
                parsed.sequenceNumber = readU32BE(data, offset + 4);
                parsed.acknowledgementNumber = readU32BE(data, offset + 8);
                int dataOffset = (u8(data, offset + 12) >> 4) & 0x0f;
                int tcpHeaderLength = dataOffset * 4;
                if (tcpHeaderLength < MIN_TCP_HEADER || data.length < offset + tcpHeaderLength) {
                    return null;
                }

                parsed.tcpFlags = u8(data, offset + 13);
                parsed.hasTcp = true;
                offset += tcpHeaderLength;
            } else if (parsed.protocol == PROTOCOL_UDP) {
                if (data.length < offset + MIN_UDP_HEADER) {
                    return null;
                }

                parsed.sourcePort = readU16BE(data, offset);
                parsed.destinationPort = readU16BE(data, offset + 2);
                parsed.hasUdp = true;
                offset += MIN_UDP_HEADER;
            }
        }

        parsed.payloadOffset = offset;
        parsed.payloadLength = Math.max(0, data.length - offset);
        return parsed;
    }

    public static String macToString(byte[] data, int offset) {
        return String.format("%02x:%02x:%02x:%02x:%02x:%02x",
                u8(data, offset), u8(data, offset + 1), u8(data, offset + 2),
                u8(data, offset + 3), u8(data, offset + 4), u8(data, offset + 5));
    }

    public static String ipToString(byte[] data, int offset) {
        return u8(data, offset) + "." + u8(data, offset + 1) + "." + u8(data, offset + 2) + "." + u8(data, offset + 3);
    }

    public static String protocolToString(int protocol) {
        return switch (protocol) {
            case PROTOCOL_ICMP -> "ICMP";
            case PROTOCOL_TCP -> "TCP";
            case PROTOCOL_UDP -> "UDP";
            default -> "Unknown";
        };
    }

    public static String tcpFlagsToString(int flags) {
        StringBuilder builder = new StringBuilder();
        appendFlag(builder, flags, 0x01, "FIN");
        appendFlag(builder, flags, 0x02, "SYN");
        appendFlag(builder, flags, 0x04, "RST");
        appendFlag(builder, flags, 0x08, "PSH");
        appendFlag(builder, flags, 0x10, "ACK");
        appendFlag(builder, flags, 0x20, "URG");
        if (builder.length() == 0) {
            return "None";
        }
        return builder.toString();
    }

    private static void appendFlag(StringBuilder builder, int flags, int mask, String label) {
        if ((flags & mask) == 0) {
            return;
        }
        if (builder.length() > 0) {
            builder.append('|');
        }
        builder.append(label);
    }

    private static int u8(byte[] data, int index) {
        return data[index] & 0xff;
    }

    private static int readU16BE(byte[] data, int index) {
        return (u8(data, index) << 8) | u8(data, index + 1);
    }

    private static long readU32BE(byte[] data, int index) {
        return ((long) u8(data, index) << 24)
                | ((long) u8(data, index + 1) << 16)
                | ((long) u8(data, index + 2) << 8)
                | u8(data, index + 3);
    }
}
