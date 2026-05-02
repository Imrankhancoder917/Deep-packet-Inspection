package packetanalyzer;

import packetanalyzer.dpi.DpiEngine;
import packetanalyzer.model.AppType;

import java.util.ArrayList;
import java.util.List;

public final class DpiMain {
    private DpiMain() {
    }

    public static void main(String[] args) {
        if (args.length < 2) {
            printUsage(args.length == 0 ? "packetanalyzer.DpiMain" : args[0]);
            System.exit(1);
        }

        String inputFile = args[0];
        String outputFile = args[1];

        DpiEngine.Config config = new DpiEngine.Config();
        List<String> blockIps = new ArrayList<>();
        List<String> blockApps = new ArrayList<>();
        List<String> blockDomains = new ArrayList<>();
        String rulesFile = "";

        for (int i = 2; i < args.length; i++) {
            String arg = args[i];
            switch (arg) {
                case "--block-ip" -> blockIps.add(requireValue(args, ++i, "--block-ip"));
                case "--block-app" -> blockApps.add(requireValue(args, ++i, "--block-app"));
                case "--block-domain" -> blockDomains.add(requireValue(args, ++i, "--block-domain"));
                case "--rules" -> rulesFile = requireValue(args, ++i, "--rules");
                case "--lbs" -> config.numLoadBalancers = Integer.parseInt(requireValue(args, ++i, "--lbs"));
                case "--fps" -> config.fpsPerLb = Integer.parseInt(requireValue(args, ++i, "--fps"));
                case "--verbose" -> config.verbose = true;
                case "--help", "-h" -> {
                    printUsage("packetanalyzer.DpiMain");
                    return;
                }
                default -> {
                    System.err.println("Unknown argument: " + arg);
                    printUsage("packetanalyzer.DpiMain");
                    System.exit(1);
                }
            }
        }

        config.rulesFile = rulesFile;

        DpiEngine engine = new DpiEngine(config);
        if (!engine.initialize()) {
            System.exit(1);
        }

        for (String ip : blockIps) {
            engine.blockIp(ip);
        }
        for (String app : blockApps) {
            engine.blockApp(AppType.fromUserValue(app));
        }
        for (String domain : blockDomains) {
            engine.blockDomain(domain);
        }

        if (!engine.processFile(inputFile, outputFile)) {
            System.err.println("Failed to process file");
            System.exit(1);
        }

        System.out.println("\nProcessing complete!");
        System.out.println("Output written to: " + outputFile);
    }

    private static String requireValue(String[] args, int index, String option) {
        if (index >= args.length) {
            System.err.println("Missing value for " + option);
            System.exit(1);
        }
        return args[index];
    }

    private static void printUsage(String program) {
        System.out.println("Usage: " + program + " <input.pcap> <output.pcap> [options]");
        System.out.println("  --block-ip <ip>        Block packets from source IP");
        System.out.println("  --block-app <app>      Block application");
        System.out.println("  --block-domain <dom>   Block domain substring");
        System.out.println("  --rules <file>         Load rules file");
        System.out.println("  --lbs <n>              Number of load balancers (default: 2)");
        System.out.println("  --fps <n>              FP threads per LB (default: 2)");
        System.out.println("  --verbose              Enable verbose output");
    }
}
