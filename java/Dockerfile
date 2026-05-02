# Multi-stage Docker build for DPI Engine
# Stage 1: Build
FROM maven:3.9.4-eclipse-temurin-21 AS builder

WORKDIR /app
COPY . .
RUN mvn clean package -DskipTests -q

# Stage 2: Runtime
FROM eclipse-temurin:21-jdk-alpine

# Install libpcap for Pcap4J
RUN apk add --no-cache libpcap libpcap-dev

# Create app user for security
RUN addgroup -g 1000 dpi && adduser -D -u 1000 -G dpi dpi

WORKDIR /app

# Copy built JAR from builder stage
COPY --from=builder /app/target/dpi-engine.jar .
COPY --from=builder /app/src/main/resources/ /app/config/

# Create log directory
RUN mkdir -p /app/logs && chown -R dpi:dpi /app

# Switch to non-root user
USER dpi

# Expose REST API port
EXPOSE 8080

# Environment variables
ENV JAVA_OPTS="-Xms512m -Xmx2g -XX:+UseG1GC -XX:MaxGCPauseMillis=200"
ENV DPI_MODE=live
ENV DPI_INTERFACE=eth0
ENV DPI_PACKET_FILTER="tcp port 443"
ENV DPI_THREADS=4
ENV DPI_RULES_FILE=/app/config/rules/default_rules.txt
ENV SERVER_PORT=8080

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=40s --retries=3 \
    CMD curl -f http://localhost:8080/api/metrics/health || exit 1

# Start application
CMD ["sh", "-c", "java $JAVA_OPTS -jar dpi-engine.jar"]
