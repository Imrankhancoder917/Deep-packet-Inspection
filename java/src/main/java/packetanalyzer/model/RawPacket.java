package packetanalyzer.model;

public record RawPacket(PcapPacketHeader header, byte[] data) {
}
