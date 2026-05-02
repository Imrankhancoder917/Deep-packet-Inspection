package packetanalyzer.model;

public record FiveTuple(long sourceIp, long destinationIp, int sourcePort, int destinationPort, int protocol) {
    public FiveTuple reverse() {
        return new FiveTuple(destinationIp, sourceIp, destinationPort, sourcePort, protocol);
    }

    @Override
    public String toString() {
        return ipToString(sourceIp) + ":" + sourcePort + " -> " + ipToString(destinationIp) + ":" + destinationPort
                + " (" + (protocol == 6 ? "TCP" : protocol == 17 ? "UDP" : "?") + ")";
    }

    private static String ipToString(long ip) {
        return (ip & 0xff) + "." + ((ip >> 8) & 0xff) + "." + ((ip >> 16) & 0xff) + "." + ((ip >> 24) & 0xff);
    }
}
