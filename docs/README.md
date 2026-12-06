# SentinelAgent Documentation

This directory contains architecture, implementation, security, detection, testing, deployment, and requirements documentation for SentinelAgent.

## Overview & Status

- [Main README](../README.md) – Project overview, capabilities, quickstart, and development commands.
- [Project Completion Report](PROJECT_COMPLETION_REPORT.md) – Complete architectural, integration, live Docker verification, and benchmark evidence report.
- [Dashboard User Guide](DASHBOARD.md) – 14-section Security Operations Dashboard, RBAC authentication, and API reference.
- [Implementation Status](IMPLEMENTATION_STATUS.md) – Stage-by-stage completion status, verified checks, and requirements-to-code mapping.
- [Architecture](ARCHITECTURE.md) – Target and implemented system architecture, data flow, and backend modes.
- [Known Limitations](KNOWN_LIMITATIONS.md) – Honest scope boundaries, unverified live-container items, and synthetic benchmark caveats.

## Security, Schema & Detection

- [Security Model](SECURITY_MODEL.md) – Identity, gateway bypass prevention, replay guards, AES-GCM store, OPA fail-closed evaluation, and API auth.
- [Detection Engine](DETECTION_ENGINE.md) – Five detection dimensions, FalkorDB graph model, and weighted `RiskEngine` (`NORMAL`/`SUSPICIOUS`/`COLLUSIVE`).
- [Event Schema](EVENT_SCHEMA.md) & [Baseline Event Schema](event-schema.md) – Security event envelope, lineage (`parent_event_id`, `root_event_id`), and `LogicalEdgeContext`.
- [Sentinel Edge Protocol](sentinel-edge-protocol.md) – Edge communication and security context.
- [Agent Registry](agent-registry.md) – Runtime registration and lifecycle management.

## Operations, Configuration & Testing

- [Configuration](CONFIGURATION.md) – Environment variables for LangGraph, Kafka, FalkorDB, OPA, workers, and API auth.
- [Deployment](DEPLOYMENT.md) – Local PowerShell and Docker Compose startup, scaling, and troubleshooting.
- [Testing](TESTING.md) – Test commands, test categories, and synthetic benchmark caveats.
- [Event Stream Architecture](event-stream-architecture.md) – Event flow, micro-batch processing, and Kafka partitioning.
- [Live Runtime](live-runtime.md) & [Audited Runtime Operations](audited-runtime-operations.md) – Local and audited runtime usage.
- [Live Dashboard Integration](live-dashboard-integration.md) – Dashboard snapshot wiring.
- [Persistent Audit Trail](persistent-audit-trail.md) – Hash-chained audit records and transactional outbox.
- [Archive Retention](archive-retention.md) – Two-phase archive, restore, and retention purge.
- [Project Requirements](requirements.md) – Functional, security, and non-functional requirements.
