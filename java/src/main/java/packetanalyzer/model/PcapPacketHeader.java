package packetanalyzer.model;

public record PcapPacketHeader(long timestampSeconds, long timestampMicros, long includedLength, long originalLength) {
}
