package packetanalyzer.model;

public record PcapGlobalHeader(
        long magicNumber,
        int versionMajor,
        int versionMinor,
        long thisZone,
        long sigFigs,
        long snapLen,
        long network,
        boolean littleEndian) {
}
