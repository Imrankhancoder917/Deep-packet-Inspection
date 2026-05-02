package packetanalyzer.model;

import java.util.Arrays;

public class ParsedPacket {
    public long timestampSeconds;
    public long timestampMicros;

    public String sourceMac = "";
    public String destinationMac = "";
    public int etherType;

    public boolean hasIp;
    public int ipVersion;
    public String sourceIp = "";
    public String destinationIp = "";
    public int protocol;
    public int ttl;

    public boolean hasTcp;
    public boolean hasUdp;
    public int sourcePort;
    public int destinationPort;

    public int tcpFlags;
    public long sequenceNumber;
    public long acknowledgementNumber;

    public byte[] packetData = new byte[0];
    public int payloadOffset;
    public int payloadLength;

    public boolean hasPayload() {
        return payloadLength > 0 && packetData.length >= payloadOffset + payloadLength;
    }

    public byte[] payloadBytes() {
        if (!hasPayload()) {
            return new byte[0];
        }
        return Arrays.copyOfRange(packetData, payloadOffset, payloadOffset + payloadLength);
    }
}
