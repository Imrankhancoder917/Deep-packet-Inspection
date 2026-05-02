package packetanalyzer.capture;

import org.pcap4j.core.PcapNetworkInterface;
import org.pcap4j.core.PcapNativeException;
import org.pcap4j.core.Pcaps;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.List;

/**
 * NetworkInterfaceManager - Utility for discovering and managing network interfaces.
 */
public class NetworkInterfaceManager {
    private static final Logger logger = LoggerFactory.getLogger(NetworkInterfaceManager.class);

    /**
     * List all available network interfaces.
     */
    public static List<String> listInterfaces() throws PcapNativeException {
        List<PcapNetworkInterface> interfaces = Pcaps.findAllDevs();
        logger.info("Found {} network interfaces", interfaces.size());

        for (PcapNetworkInterface iface : interfaces) {
            logger.info("  - {} (description: {})", iface.getName(),
                    iface.getDescription() != null ? iface.getDescription() : "N/A");
        }

        return interfaces.stream().map(PcapNetworkInterface::getName).toList();
    }

    /**
     * Get the description of an interface.
     */
    public static String getInterfaceDescription(String interfaceName) throws PcapNativeException {
        List<PcapNetworkInterface> interfaces = Pcaps.findAllDevs();
        for (PcapNetworkInterface iface : interfaces) {
            if (iface.getName().equals(interfaceName)) {
                return iface.getDescription();
            }
        }
        return null;
    }

    /**
     * Check if an interface exists and is valid.
     */
    public static boolean isValidInterface(String interfaceName) throws PcapNativeException {
        List<PcapNetworkInterface> interfaces = Pcaps.findAllDevs();
        return interfaces.stream().anyMatch(i -> i.getName().equals(interfaceName));
    }

    /**
     * Get the default interface (usually the first non-loopback interface).
     */
    public static String getDefaultInterface() throws PcapNativeException {
        List<PcapNetworkInterface> interfaces = Pcaps.findAllDevs();
        if (interfaces.isEmpty()) {
            throw new PcapNativeException("No network interfaces found");
        }

        // Try to find the first non-loopback interface
        for (PcapNetworkInterface iface : interfaces) {
            if (!iface.getName().contains("lo")) {
                logger.info("Using default interface: {}", iface.getName());
                return iface.getName();
            }
        }

        // Fall back to first interface
        String defaultIface = interfaces.get(0).getName();
        logger.info("Using first available interface: {}", defaultIface);
        return defaultIface;
    }
}
