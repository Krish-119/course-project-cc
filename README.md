# AIOps Root Cause Analysis Using Metrics, Logs and Distributed Traces

Cloud Computing course project.

## Overview
The platform monitors cloud-native applications, detects sustained abnormal behavior, ranks likely root causes, retrieves troubleshooting guidance and separates authorization of corrective actions from independent recovery verification.

## Monitored applications
- Seat Reservation System: booking gateway, downstream services and database connection pool.
- Order Processor: asynchronous order processing and queue backlog.

## Architecture
```mermaid
flowchart TD
    A[Applications in Kubernetes] --> B[Prometheus: metrics]
    A --> C[Loki: logs]
    A --> D[Tempo: distributed traces]
    B --> E[Intelligence worker]
    C --> E
    D --> E
    E --> F[Incident detection and root cause ranking]
    F --> G[Knowledge retrieval and recommendations]
    G --> H[Policy and approval]
    H --> I[Controlled recovery executor]
    I --> J[Independent recovery verifier]
    F --> K[Operations dashboard]
    J --> K
```

## Technology stack
Docker, Kubernetes in Docker (KIND), Calico, OpenTelemetry, Prometheus, Loki, Tempo, React, FastAPI, PostgreSQL, pgvector and MinIO. The booking gateway Horizontal Pod Autoscaler supports one to three replicas.

## Machine learning and evaluation
The primary diagnosis model is Logistic Regression, using a 97-position numerical feature representation. Histogram Gradient Boosting is a shadow comparison model, and a Temporal Convolutional Neural Network is an offline comparator. Model development used 480 simulated episodes (288 training, 96 validation, 96 held-out test).

- Healthy control: 60 successful requests.
- Repeat queue fault: existing incident updated after 98.99 seconds.
- Synthetic single-fault localization: correct component and mechanism ranked first in 113 of 120 episodes (94.17%).

These results do not establish real-world generalization. Operational dispatch remained disabled during qualification; autonomous remediation has not been qualified.

## Repository status
This README summarizes the academic project report. The original reports, PowerPoint presentations, viva preparation files and implementation source code are not yet present in this repository.
