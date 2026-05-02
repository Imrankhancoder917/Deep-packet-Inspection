package packetanalyzer.dpi;

import packetanalyzer.model.FiveTuple;
import packetanalyzer.model.ParsedPacket;
import packetanalyzer.model.RawPacket;

public record PacketJob(long packetId, RawPacket rawPacket, ParsedPacket parsedPacket, FiveTuple tuple) {
}
