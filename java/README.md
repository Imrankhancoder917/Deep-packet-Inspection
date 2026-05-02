# Java Module Guide

This directory contains the Java implementation of the packet analyzer and DPI engine.

For the full project guide, architecture notes, and end-to-end usage, see [../README.md](../README.md).

## What this module provides

- PCAP read/write support
- Ethernet, IPv4, TCP, and UDP parsing
- TLS SNI extraction
- Single-threaded packet analysis
- Multithreaded DPI processing
- Rule-based filtering
- Connection tracking and metrics
- Spring Boot metrics endpoints

## Build

The Java module now builds with Maven.

```bash
cd java
/Users/imrankhan/.maven/maven-3.9.15\(1\)/bin/mvn clean package -DskipTests
```

The executable JAR is written to `java/target/dpi-engine.jar`.

The `build.sh` script is kept for convenience and now wraps the Maven build.

## Run the simple analyzer

```bash
java -cp target/dpi-engine.jar packetanalyzer.Main ../test_dpi.pcap --max-packets 5
```

Useful options:

- `--output <file>` write forwarded packets to a new PCAP file
- `--max-packets <n>` stop after `n` packets
- `--block-ip <ip>` block packets from a source IP
- `--block-app <app>` block an application name
- `--block-domain <domain>` block domains containing a substring

## Run the DPI engine

```bash
java -jar target/dpi-engine.jar ../test_dpi.pcap filtered.pcap --lbs 2 --fps 2 --verbose
```

Useful options:

- `--block-ip <ip>` block packets from a source IP
- `--block-app <app>` block an application name
- `--block-domain <domain>` block domains containing a substring
- `--rules <file>` load blocking rules from a text file
- `--lbs <n>` number of load balancer threads
- `--fps <n>` number of fast-path workers per load balancer
- `--verbose` enable verbose output

## Example rules file

```text
# comment lines are ignored
ip 192.168.1.50
app YouTube
domain tiktok.com
```

## REST API

The Spring Boot application exposes metrics endpoints in `packetanalyzer.api.DPIMetricsController`.

- `GET /api/metrics/current`
- `GET /api/metrics/summary`
- `GET /api/metrics/flows`
- `POST /api/metrics/reset`
- `GET /api/metrics/health`

## Directory layout

```text
java/
├── build.sh
├── Dockerfile
├── docker-compose.yml
├── pom.xml
├── README.md
├── IMPLEMENTATION_SUMMARY.md
├── README_PRODUCTION.md
└── src/main/java/packetanalyzer/
	├── Main.java
	├── DpiMain.java
	├── DpiApplication.java
	├── api/
	├── anomaly/
	├── benchmark/
	├── capture/
	├── dpi/
	├── io/
	├── metrics/
	├── model/
	├── net/
	└── rules/
```

## Notes

- The repo includes optional capture and benchmark sources, but the default Maven build is focused on the core PCAP/DPI path.
- Sample PCAPs are stored at the repository root.
- The root [README.md](../README.md) is the full project guide.
