🚀 Deep Packet Inspection (DPI) Engine

A high-performance, multithreaded Deep Packet Inspection system built in Java 21 for real-time network traffic analysis, classification, and filtering.

Designed as a production-style backend + systems project, this engine processes network packets, extracts application-level insights from encrypted traffic, and applies rule-based filtering with observability and scalability in mind.

⚡ Key Highlights
🔍 TLS SNI Extraction — Classify HTTPS traffic without decryption
⚙️ Multithreaded Architecture — Load-balanced packet processing pipeline
📊 Real-Time Metrics & REST API — Observability built-in
🧠 Flow Tracking (5-Tuple) — Stateful connection analysis
🛡️ Rule-Based Filtering — Block traffic by IP, domain, or application
📦 Docker Support — Easy deployment and portability
🏗️ System Architecture
Network / PCAP Input
        │
        ▼
[ Packet Reader / Capture ]
        │
        ▼
[ Load Balancers (Hash 5-tuple) ]
        │
        ▼
[ Fast-Path Workers ]
  ├─ Parse (Ethernet/IP/TCP/UDP)
  ├─ Extract TLS SNI
  ├─ Track Flows
  ├─ Apply Rules
  ├─ Collect Metrics
        │
        ▼
[ Output ]
  ├─ Filtered PCAP
  ├─ Metrics API

👉 Full design: see ARCHITECTURE.md

🧠 Core Features
🔹 Packet Parsing
Ethernet, IPv4, TCP, UDP parsing
Header + payload extraction
Zero-copy style processing (Java ByteBuffer)

🔹 TLS SNI Inspection

Extracts domain from TLS ClientHello
Enables classification of encrypted HTTPS traffic
Example: www.youtube.com → YouTube

🔹 Multithreaded DPI Engine
Load balancers + worker threads
Consistent hashing (5-tuple)
Thread-safe queues & atomic metrics
🔹 Rule-Based Filtering

Supports:

IP blocking
Domain filtering
Application-based blocking

Example:

domain youtube.com BLOCK
ip 192.168.1.50 BLOCK
🔹 Metrics & Observability
Packets processed
Throughput (MB/s)
Latency (µs)
Block vs allow ratio

REST APIs:

GET /api/metrics/current
GET /api/metrics/summary
GET /api/metrics/flows
🔹 Docker Deployment
docker-compose up -d
🚀 Quick Start
1. Build
cd java/
mvn clean package -DskipTests
2. Run DPI Engine
java -jar target/dpi-engine.jar test_dpi.pcap output.pcap
3. Apply Rules
java -jar target/dpi-engine.jar test_dpi.pcap output.pcap \
  --block-app YouTube \
  --block-domain tiktok.com \
  --lbs 4 --fps 2
📊 Example Output
Total Packets: 77
Forwarded:     69
Dropped:       8

Throughput:    45 MB/s
Latency:       120 µs
📁 Project Structure
java/src/main/java/packetanalyzer/
├── dpi/        # Core DPI engine
├── net/        # Packet parsing + SNI extraction
├── io/         # PCAP reader/writer
├── rules/      # Rule engine
├── metrics/    # Performance tracking
├── api/        # REST endpoints
├── model/      # Data models
🧪 Test Data
test_dpi.pcap — sample traffic
generate_test_pcap.py — custom test generator
🧨 Engineering Highlights

This project demonstrates:

Low-level network protocol understanding
Concurrent system design
Application-layer traffic inspection
Backend observability patterns
System-level performance thinking
⚠️ Limitations
Primarily PCAP-based (batch processing focus)
Rule engine is basic (no full signature engine yet)
No QUIC/HTTP3 support
🎯 Future Improvements
Live packet capture integration
Advanced signature engine (Snort-style)
Real-time dashboard (WebSockets)
Performance benchmarking (thread scaling)
🏁 Summary

This project evolves a basic packet analyzer into a scalable DPI system, combining:

Networking + Systems + Backend Engineering