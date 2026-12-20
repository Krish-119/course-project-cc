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

These results do not establish real-world generalization. These benchmark results are separate from the controlled December 20 rehearsal, in which one administrator-approved database pool repair was verified. Operational dispatch is disabled by default.

## Latest project package (20 December 2026)

- [Setup and demo guide](00_START_HERE_SETUP_AND_DEMO_GUIDE.md)
- [Implementation source and setup](PROJECT_CODEBASE/README.md)
- [Repository map](PROJECT_CODEBASE/REPOSITORY_MAP.md)
- [Presentation](01_AIOps_Presentation.pptx)
- [Project report](02_AIOps_Project_Report.docx)
- [Draft research paper](03_AIOps_Draft_Research_Paper.docx)
- [Complete project explanation](04_Complete_Project_Explanation.docx)
- [Viva study guide](05_Learning_and_Viva_Study_Guide.md)
- [Demo commands and recorded verdict](06_Demo_Verdict_and_PowerShell_Commands.md)
- [Rehearsal evidence](06_rehearsal_evidence.json)
- [Architecture diagrams](07_Architecture_Diagrams/)
- [Verified screenshots](08_Live_Verified_Screenshots/)
- [Prior submission PDFs (historical)](legacy_pdf/)

The source package is local-first and includes Kubernetes deployment manifests, the backend, frontend, model artifacts, runbooks, scripts and tests. Installed dependencies and live credentials are excluded. Follow the setup guide for local installation.
