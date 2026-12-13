# NEXGUARD — PROJECT INITIATION AND ARCHITECTURE PACKAGE

**Product:** NexGuard  
**Tagline:** Beyond Cybersecurity. Towards Complete Information Security.  
**Date:** 2026-11-17  
**Status:** Phase 0 — Requirements and Architecture  
**Prepared by:** CTO / Principal Software Architect (Copilot)  
**Language:** English (all technical explanations, code, identifiers, API names, and documentation)

---

## 1. Executive Summary

We are building an integrated, modular Information Security platform called NexGuard. The goal is not just another security monitoring tool, but an ecosystem that helps organizations protect digital and physical assets, manage risks, strengthen governance, and improve readiness for internationally recognized security standards.

The platform consists of three independently deployable products:

1. **NexGuard Cyber Security Suite** — the core product and highest development priority.
2. **NexGuard Physical Security Suite** — an independent product for monitoring physical assets.
3. **NexGuard Security Intelligence & Integration Add-on** — an optional component that connects both products when needed.

The primary development focus is on the Cyber Security Suite, especially vulnerability management, penetration testing, AI-assisted web security analysis, risk intelligence, GRC, and SOC.

---

## 2. Project Vision

We are building an integrated Information Security ecosystem that goes beyond fragmented security tools and disconnected processes toward a unified platform connecting asset management, vulnerability assessment, penetration testing, AI-powered web security analysis, risk management, Governance Risk and Compliance (GRC), and security operations and incident management.

---

## 3. Problem Statement

Organizations today rely on separate products for:

- Network and vulnerability scanning.
- Web application and API penetration testing.
- Security monitoring and SIEM.
- Risk management.
- GRC and compliance.
- Physical asset monitoring.
- Incident management.

These tools operate in isolation, leading to:

- Fragmented security data that is difficult to correlate.
- Difficulty prioritizing based on business context.
- Duplicated efforts and lack of coordination between security teams.
- Absence of intelligent analysis connecting vulnerabilities, assets, risks, and incidents.

NexGuard solves this problem through a unified platform connecting these capabilities while maintaining independence of each product, and adds original value through AI-powered analysis, context-aware risk prioritization, and evidence-based compliance management.

---

## 4. Product Differentiation

NexGuard's original value does not come merely from displaying third-party tool results in a unified dashboard, but from:

1. **Unified Cyber Asset Management** — comprehensive asset inventory with classification, criticality, ownership, and relationships.
2. **Security Assessment Orchestration** — orchestration of vulnerability scans and penetration tests.
3. **Normalized Vulnerability and Penetration Test Findings** — normalizing results from different tools into a common format.
4. **AI-Assisted Web Application Security Analysis** — code analysis, test planning, finding analysis, and remediation assistance.
5. **Context-Aware Risk Prioritization** — connecting assets → findings → risks → controls → evidence → corrective actions.
6. **AI-Assisted GRC and Policy Generation** — generating policies and managing compliance based on company profile and selected standards.
7. **Compliance Evidence and Control Management** — evidence-based assessment for external audit readiness.
8. **SOC Alert Enrichment and Incident Intelligence** — enriching alerts with asset, vulnerability, and risk context.
9. **Independent Physical Security Event Management** — a separate platform for monitoring physical assets and sensors.
10. **Cross-Domain Cyber-Physical Event Correlation** — correlating events from both domains to create potentially related incidents.

---

## 5. Target Users

| Category | Description |
|----------|-------------|
| Information Security Teams (SecOps) | Vulnerability management, penetration testing, alert monitoring, incident response. |
| SOC Analysts | Alert monitoring, investigation, response, incident timeline management. |
| GRC Officers | Policy management, control management, compliance, audit preparation. |
| Risk Managers | Risk assessment, risk register, corrective actions. |
| PSOC Analysts (Physical Security) | Physical event monitoring, physical incident management, investigation. |
| System Administrators | User, role, permission, and tenant management. |
| Developers | Receiving secure coding recommendations, reviewing patch proposals, tracking fixes. |

---

## 6. User Roles and Permissions

| Role | Permissions |
|------|-------------|
| Super Admin | Full system management, tenants, users, roles, global settings. |
| Organization Admin | Organization management, users within organization, assets, policies, reports. |
| Security Analyst | Scan management, vulnerabilities, penetration tests, findings, security reports. |
| SOC Analyst | Alert monitoring, enrichment, incident management, investigation timelines. |
| GRC Officer | Policy management, controls, compliance assessments, evidence, gap analysis. |
| Risk Manager | Risk register management, risk assessment, corrective actions. |
| PSOC Analyst | Physical event monitoring, physical incident management, investigation. |
| PSOC Supervisor | Supervision of PSOC analysts, approval of physical responses. |
| Developer | View code analysis results, review remediation proposals, track fixes. |
| Auditor (Read-only) | View reports, logs, evidence for auditing. |

**Principle of Least Privilege:** Each role receives only the minimum permissions necessary to perform its tasks.  
**Tenant Isolation:** Data for each tenant is isolated from other tenants at the database and query level.

---

## 7. Functional Requirements

### FR-01: Authentication & Authorization
- Login using JWT or a suitable Identity Provider.
- Session management and expiration.
- RBAC with defined roles and granular permissions.
- Multi-factor authentication (MFA) for high-privilege users.

### FR-02: Tenant Management
- Create and manage tenants (organizations).
- Isolate tenant data.
- Invite users to join a tenant.

### FR-03: Cyber Asset Inventory
- Network asset discovery (Nmap).
- Inventory of servers, endpoints, network devices, web applications, APIs.
- Asset classification, criticality, ownership, exposure information, asset relationships.
- Link assets to tenants.

### FR-04: Vulnerability Assessment & Management
- Network vulnerability scanning (Greenbone/OpenVAS).
- Vulnerability identification, CVE information, CVSS severity information.
- Finding validation, false-positive management.
- Vulnerability prioritization, remediation tracking, retesting.
- Vulnerability reporting.

### FR-05: Network Penetration Testing
- Network penetration test project management.
- Authorization and Rules of Engagement.
- Target scope definition.
- Test execution records, evidence collection, finding validation.
- Risk classification, professional reports, remediation, retesting.

### FR-06: Web Application & API Penetration Testing
- Web application and API inventory.
- Web testing projects.
- Authorized test scopes.
- API endpoint management.
- Test case recording, Burp Suite result import, manual findings.
- Evidence attachment, vulnerability classification, reporting, remediation tracking, retesting.

### FR-07: AI-Powered Web Security Analysis
- Analyze authorized source code to identify weaknesses.
- AI-assisted security test planning.
- Analyze imported findings, identify duplicates, explain technical impact.
- Suggest false positives, map findings to CWE/OWASP.
- Separate confidence from technical severity.
- AI-generated findings remain unverified until validation.
- Remediation assistance: root cause explanation, secure coding practices, remediation approaches, optional code patch proposals.
- Mandatory human review before adopting any code changes.

### FR-08: Risk Management & GRC
- Company Security Profiling.
- Standards and Controls Library (ISO 27001, ISO 27002, NIST CSF 2.0, NIST RMF).
- AI Policy Generator (with mandatory human review and approval).
- Control assessment, evidence management, compliance gap analysis.
- Corrective actions, audit preparation, compliance reporting.
- Risk Engine: connecting assets → findings → risks → controls → evidence → corrective actions.

### FR-09: SOC & Security Operations
- Wazuh integration as the initial SIEM and security monitoring engine.
- Log and alert collection, alert normalization.
- MITRE ATT&CK mapping.
- Alert enrichment with asset, vulnerability, and risk context.
- Incident management, investigation timeline, response playbooks.
- Security reporting.

### FR-10: Physical Security Suite (Independent Platform)
- Physical asset inventory (safes, laboratory equipment, computers, etc.).
- Sensor device registration, device authentication, heartbeat monitoring.
- Physical event detection (unauthorized door opening, cabinet tampering, sensor disconnection, etc.).
- Physical event and incident management.
- Dedicated Physical Security dashboard.
- Primary operational role: PSOC Analyst.

### FR-11: Cyber-Physical Integration (Optional Add-on)
- Secure API communication, Webhooks.
- Event validation and normalization.
- Asset mapping between platforms.
- Context enrichment, cross-domain event correlation.
- Unified incident creation, response orchestration, approval workflows.
- Delivery retry, idempotency, integration audit logs.

### FR-12: Audit Logging & Security
- Log all important actions (who did what and when).
- Encrypt sensitive data, secrets management.
- Rate limiting, HTTPS/TLS.
- Secure database access, dependency security.

---

## 8. Non-Functional Requirements

| Category | Requirement |
|----------|-------------|
| Security | Authentication, authorization, tenant isolation, least privilege, secure password hashing, HTTPS/TLS, rate limiting, audit logging, secure API design, secure database access, dependency security, backup and recovery. |
| Scalability | Modular design, multi-tenant support, asynchronous processing for heavy tasks (scanning, AI analysis). |
| Maintainability | Clean Architecture, SOLID, separation of concerns, modular design, API documentation, database migrations, structured logging. |
| Performance | API response under 500ms for normal requests, asynchronous processing for heavy tasks. |
| Reliability | High availability for core services, retry mechanisms for integrations, failure isolation between modules. |
| Deployability | Docker/Docker Compose, separate development, testing, and production environments. |
| Testability | Unit tests, integration tests, end-to-end tests, API security tests, tenant isolation tests. |
| Observability | Structured logging, performance metrics, alerts for critical errors. |

---

## 9. Complete Module Breakdown

### Module 1: Asset, Vulnerability, and Penetration Testing Management
- Cyber Asset Discovery and Inventory
- Vulnerability Assessment and Management
- Network Penetration Testing
- Web Application and API Penetration Testing

### Module 2: AI-Powered Web Application Security Analysis
- Open-Source AI Model Research
- AI Code Vulnerability Analysis
- AI-Assisted Security Test Planning
- AI-Assisted Finding Analysis
- AI Remediation Assistant
- AI Architecture (Model Adapter)
- AI Evaluation

### Module 3: Risk Management and GRC
- Company Security Profiling
- AI Policy Generator
- Standards and Controls Library
- Compliance Management
- Risk Engine

### Module 4: SOC and Security Operations
- Wazuh Integration
- Log and Alert Collection
- Alert Normalization
- MITRE ATT&CK Mapping
- Alert Enrichment
- Incident Management
- Investigation Timeline
- Response Playbooks
- Security Reporting

### Module 5: Physical Security Platform (Independent)
- Physical Asset Inventory
- Sensor and Device Management
- Physical Event Detection
- Physical Security Monitoring
- Physical Architecture (ESP32 → MQTT → Backend → Dashboard)

### Module 6: Security Intelligence and Integration (Optional Add-on)
- Secure API Communication
- Webhooks
- Event Validation and Normalization
- Asset Mapping
- Context Enrichment
- Cross-Domain Event Correlation
- Unified Incident Creation
- Response Orchestration
- Approval Workflows
- Delivery Retry and Idempotency
- Integration Audit Logs

---

## 10. High-Level Architecture

```mermaid
graph TB
    subgraph Client_Layer [Client Layer]
        UI[User Interface - Vue.js 3 + TypeScript]
        API_Client[API Client - REST]
    end

    subgraph API_Gateway [API Gateway - FastAPI]
        Auth[Authentication and Authorization - JWT/RBAC]
        Tenant[Tenant Isolation]
        RateLimit[Rate Limiting]
    end

    subgraph Cyber_Platform [Cyber Security Platform - Cyber Security Suite]
        Asset[Cyber Asset Management]
        Vuln[Vulnerability Management]
        Pentest[Penetration Testing Management]
        WebSec[AI-Powered Web Security Analysis]
        Risk[Risk Management and GRC]
        SOC[Security Operations Center - SOC]
        Audit[Audit Logging]
    end

    subgraph Physical_Platform [Physical Security Platform - Physical Security Suite]
        PA[Physical Asset Inventory]
        SD[Sensor and Device Management]
        ED[Physical Event Detection]
        PD[Physical Incident Management]
        Dashboard[Physical Security Dashboard]
    end

    subgraph Integration [Security Intelligence Integration Layer]
        API_Comm[Secure API Communication]
        Webhooks[Webhooks]
        Correlation[Cyber-Physical Event Correlation]
        Unified[Unified Incident Creation]
    end

    subgraph External_Tools [External Tools]
        Nmap[Nmap - Network Discovery]
        OpenVAS[Greenbone/OpenVAS - Vulnerability Scanning]
        Burp[Burp Suite - Web Application Testing]
        Wazuh[Wazuh - SIEM]
        AI_Model[Open-Weight AI Models]
    end

    subgraph Data_Layer [Data Layer]
        CyberDB[(Cyber Security Database - PostgreSQL)]
        PhysicalDB[(Physical Security Database - PostgreSQL)]
        IntegrationDB[(Integration Database - PostgreSQL)]
    end

    UI --> API_Client
    API_Client --> API_Gateway
    API_Gateway --> Cyber_Platform
    API_Gateway --> Physical_Platform
    API_Gateway --> Integration

    Cyber_Platform --> CyberDB
    Physical_Platform --> PhysicalDB
    Integration --> IntegrationDB

    Cyber_Platform -.-> External_Tools
    Physical_Platform -.-> External_Tools
    Integration -.-> External_Tools
```

---

## 11. Cyber Platform Architecture (Detailed)

```mermaid
graph TD
    subgraph API_Layer [API Layer - FastAPI]
        Auth[Authentication and Authorization]
        Assets_API[Assets API]
        Scan_API[Scan API]
        Pentest_API[Penetration Testing API]
        WebSec_API[AI Web Security Analysis API]
        Risk_API[Risk and GRC API]
        SOC_API[SOC API]
        Audit_API[Audit API]
    end

    subgraph Service_Layer [Service Layer - Business Logic]
        AssetSvc[Asset Service]
        ScanSvc[Scan Orchestration Service]
        PentestSvc[Penetration Testing Service]
        WebSecSvc[AI Analysis Service]
        RiskSvc[Risk Service]
        SOCSvc[SOC Service]
        AuditSvc[Audit Service]
    end

    subgraph Integration_Layer [External Tool Integration Layer]
        NmapInt[Nmap Integration]
        OpenVASInt[OpenVAS Integration]
        BurpInt[Burp Suite Integration]
        WazuhInt[Wazuh Integration]
    end

    subgraph AI_Layer [AI Layer]
        ModelReg[Model Registry]
        ModelAdapter[Model Adapter Interface]
        Inference[Inference Service]
        PromptMgmt[Prompt Management]
        RAG[RAG Knowledge Base]
        Validation[Output Validation]
        Eval[Evaluation Framework]
    end

    subgraph Data_Layer [Data Layer - PostgreSQL]
        CyberDB[(Cyber Security Database)]
    end

    API_Layer --> Service_Layer
    Service_Layer --> Integration_Layer
    Service_Layer --> AI_Layer
    Service_Layer --> Data_Layer
```

### Cyber Platform Components:

| Component | Responsibility |
|-----------|---------------|
| API Layer | REST endpoints, authentication, authorization, tenant isolation, rate limiting. |
| Service Layer | Business logic for each module (assets, scans, penetration testing, etc.). |
| Integration Layer | Integration with Nmap, OpenVAS, Burp Suite, Wazuh. |
| AI Layer | Model registry, model adapters, inference service, prompt management, RAG, output validation, evaluation. |
| Data Layer | Independent PostgreSQL database for the Cyber Security platform. |

---

## 12. AI Web Security Analysis Architecture

```mermaid
graph TD
    subgraph Input [Inputs - Untrusted]
        SourceCode[Authorized Source Code]
        HTTPResponses[HTTP Responses]
        ToolResults[Tool Results such as Burp Suite]
        Documents[Imported Documents]
    end

    subgraph Security_Layer [Security Layer - Prompt Injection Protection]
        InputValidation[Input Validation]
        PromptSanitization[Prompt Sanitization]
        OutputValidation[Output Validation]
    end

    subgraph Model_Layer [Model Layer]
        ModelRegistry[Model Registry]
        ModelAdapter[Model Adapter - Unified Interface]
        InferenceService[Inference Service]
    end

    subgraph Processing_Layer [Processing Layer]
        CodeAnalysis[Code Analysis]
        TestPlanning[Test Planning]
        FindingAnalysis[Finding Analysis]
        Remediation[Remediation Assistance]
    end

    subgraph Knowledge_Layer [Knowledge Layer]
        RAG[RAG Knowledge Base - OWASP, CWE]
        PromptMgmt[Prompt Management]
    end

    subgraph Review_Layer [Human Review Layer]
        HumanReview[Mandatory Human Review]
        Approval[Proposal Approval]
    end

    Input --> Security_Layer
    Security_Layer --> Model_Layer
    Model_Layer --> Processing_Layer
    Processing_Layer --> Knowledge_Layer
    Processing_Layer --> Review_Layer
    Review_Layer --> Output[Documented and Verified Outputs]
```

### AI Principles in NexGuard:

1. **AI enhances security professionals' work, does not replace them.**
2. **No full autonomy for the model to perform penetration testing.**
3. **Separate confidence from technical severity.**
4. **AI-generated findings remain unverified until validation.**
5. **Protection against prompt injection — treat all inputs as untrusted.**
6. **No unrestricted shell, network, or autonomous exploitation access for models.**
7. **Mandatory human review before adopting any code changes.**

---

## 13. Physical Security Architecture

```mermaid
graph TD
    subgraph Sensors [Sensors - ESP32]
        Motion[Motion Sensor]
        Magnetic[Magnetic Sensor]
        Door[Door Sensor]
        Temp[Temperature Sensor]
        Tamper[Tamper Sensor]
    end

    subgraph Gateway [Edge Gateway]
        MQTT[MQTT over TLS]
        DeviceAuth[Device Authentication]
        Buffering[Local Buffering]
    end

    subgraph Physical_Backend [Physical Security Backend - Independent]
        DeviceReg[Device Registration]
        Telemetry[Telemetry Ingestion]
        EventDetection[Physical Event Detection]
        IncidentMgmt[Physical Incident Management]
        Dashboard[Physical Security Dashboard]
    end

    subgraph Physical_DB [(Physical Security Database - PostgreSQL)]
        PA[Physical Assets]
        SD[Sensors and Devices]
        TE[Telemetry]
        EV[Physical Events]
        PI[Physical Incidents]
    end

    Sensors --> Gateway
    Gateway --> Physical_Backend
    Physical_Backend --> Physical_DB
```

### Physical Security Platform Characteristics:

- **Complete independence:** Separate frontend, backend, database, authentication, and permissions from the Cyber Security platform.
- **Hardware:** ESP32, motion sensors, magnetic sensors, door sensors, temperature sensors, tamper sensors.
- **Communication:** MQTT over TLS with device authentication and local buffering.
- **Primary operational role:** PSOC Analyst.
- **Additional roles:** PSOC Supervisor, Physical Security Administrator.

---

## 14. Integration Architecture

```mermaid
graph TD
    subgraph Cyber_Platform [Cyber Security Platform]
        CyberEvents[Cyber Events]
        CyberAssets[Cyber Assets]
        CyberIncidents[Cyber Incidents]
    end

    subgraph Integration_Service [Integration Service - Independent]
        API_Comm[Secure API Communication]
        Webhooks[Webhooks]
        EventValidation[Event Validation]
        EventNormalization[Event Normalization]
        AssetMapping[Asset Mapping]
        ContextEnrichment[Context Enrichment]
        Correlation[Cross-Domain Event Correlation]
        UnifiedIncident[Unified Incident Creation]
        Retry[Delivery Retry]
        Idempotency[Idempotency]
        AuditLog[Integration Audit Logs]
    end

    subgraph Physical_Platform [Physical Security Platform]
        PhysicalEvents[Physical Events]
        PhysicalAssets[Physical Assets]
        PhysicalIncidents[Physical Incidents]
    end

    Cyber_Platform <--> Integration_Service
    Physical_Platform <--> Integration_Service

    Integration_Service --> Integration_DB[(Integration Database - PostgreSQL)]
```

### Integration Principles:

- **No merging of core databases:** Each platform maintains its independent database.
- **Platforms operate independently during integration outages.**
- **Communication via REST APIs and Webhooks initially, RabbitMQ when needed.**
- **Correlation does not prove an attack, only indicates potential association.**
- **High-impact response actions require authorization and human approval.**

---

## 15. Database Ownership Architecture

```mermaid
graph TD
    subgraph Cyber_DB [(Cyber Security Database)]
        CA[Cyber Assets]
        SC[Scans]
        PP[Penetration Test Projects]
        FI[Findings]
        RI[Risks]
        PO[Policies]
        CO[Controls]
        CA2[Compliance Assessments]
        SI[SOC Incidents]
    end

    subgraph Physical_DB [(Physical Security Database)]
        PA[Physical Assets]
        SE[Sensors]
        DE[Devices]
        TE[Telemetry]
        PE[Physical Events]
        PI[Physical Incidents]
    end

    subgraph Integration_DB [(Integration Database)]
        AM[Asset Mappings]
        DS[Event Delivery State]
        CR[Correlation References]
        IR[Idempotency Records]
        RS[Retry State]
        AL[Integration Audit Logs]
    end
```

### Data Ownership Rules:

1. **Cyber Security Platform owns:** Cyber assets, scans, penetration test projects, findings, risks, policies, controls, compliance assessments, SOC incidents.
2. **Physical Security Platform owns:** Physical assets, sensors, devices, telemetry, physical events, physical incidents.
3. **Integration Service owns:** Asset mappings, event delivery state, correlation references, idempotency records, retry state, integration audit logs.

**No shared database that tightly couples the independent products.**

---

## 16. Technology Stack Justification

| Component | Technology | Justification |
|-----------|-----------|---------------|
| Frontend | Vue.js 3 | Modern, flexible, maintainable framework with rich ecosystem. |
| Frontend Language | TypeScript | Type safety, better maintainability for large codebases. |
| Backend | Python | Rich ecosystem for security and AI, fast development. |
| Backend Framework | FastAPI | High performance, async support, automatic OpenAPI documentation. |
| Database | PostgreSQL | Reliability, JSONB support, scalability, free and open source. |
| ORM | SQLAlchemy | Mature, flexible, Alembic migration support. |
| Migrations | Alembic | SQLAlchemy standard, schema version management. |
| API Documentation | OpenAPI / Swagger | Automatic documentation from FastAPI, easy testing and integration. |
| Authentication | JWT or suitable Identity Provider | Stateless, scalable, widely supported. |
| Authorization | RBAC | Clear authorization model suitable for security roles. |
| Network Discovery | Nmap | Industry standard for network discovery and port/service enumeration. |
| Vulnerability Assessment | Greenbone / OpenVAS | Mature open-source vulnerability scanner, CVE/CVSS support. |
| Web Testing | Burp Suite | Industry standard for web application and API testing. |
| AI Models | Evaluated open-weight models | Flexibility, potential commercial licensing, deployment control. |
| SIEM | Wazuh | Mature open-source SIEM, good log and alert integration. |
| Physical Hardware | ESP32 | Low cost, Wi-Fi and Bluetooth support, large ecosystem. |
| Device Messaging | MQTT over TLS | Lightweight IoT protocol, secure with TLS. |
| Integration | REST APIs and Webhooks | Simple, widely compatible, easy to deploy. |
| Message Broker | RabbitMQ when needed | Reliability, asynchronous delivery, retry mechanisms. |
| AI Knowledge Retrieval | RAG | Improves answer accuracy using documented sources (OWASP, CWE). |
| Deployment | Docker / Docker Compose | Environment isolation, easy deployment, reproducibility. |
| Testing | Pytest and frontend testing tools | Python testing standard, good coverage. |
| Version Control | Git / GitHub | Industry standard, collaboration, change tracking. |

---

## 17. External Tool Integration Strategy

| Tool | Purpose | Integration Method | Notes |
|------|---------|-------------------|-------|
| Nmap | Network discovery, port and service enumeration | Command-line invocation, result parsing | Not a complete penetration testing engine; used for discovery and enumeration. |
| Greenbone / OpenVAS | Network vulnerability scanning | API, result import | Mature open-source vulnerability scanner, CVE/CVSS support. |
| Burp Suite | Web application and API testing | Result import, integration where supported | Industry standard, manual and automated results. |
| Wazuh | SIEM, log and alert collection | API, alert collection | We do not build a SIEM engine from scratch; we build an intelligence layer around it. |
| AI Models | Code analysis, test planning, finding analysis | Inference via API or local | Open-weight models, mandatory human review. |

### Integration Principles:

- **Integrate with mature tools instead of reinventing them.**
- **Complement tools with our own intelligence layer (normalization, prioritization, AI analysis).**
- **Every scan or penetration test must be explicitly authorized, scoped, logged, and controlled.**
- **Results from external tools are treated as untrusted inputs until verified.**

---

## 18. AI Model Evaluation Strategy

### Candidate Models for Evaluation:

| Model | Proposed Purpose | Status |
|-------|-----------------|--------|
| Qwen3-Coder | Code understanding, repository-level analysis | Candidate |
| RedSage | Cybersecurity-oriented reasoning | Candidate |
| WhiteRabbitNeo | Cybersecurity | Candidate |
| Other open-weight models | Web security analysis | Under research |

### Evaluation Criteria:

1. **Precision** — Percentage of correct results out of total detected results.
2. **Recall** — Percentage of detected vulnerabilities out of total actual vulnerabilities.
3. **F1 Score** — Harmonic mean of precision and recall.
4. **False-Positive Rate** — Percentage of incorrect results.
5. **Evidence Correctness** — Accuracy of evidence associated with findings.
6. **Finding Reproducibility** — Ability to reproduce the finding.
7. **Severity Classification Quality** — Accuracy of vulnerability severity classification.
8. **Remediation Recommendation Quality** — Usefulness and accuracy of fix suggestions.
9. **Inference Latency** — Model response time.
10. **Hardware and Deployment Cost** — Hardware requirements and operational cost.

### Evaluation Methodology:

1. **Repeatable testing environment** using intentionally vulnerable applications and safe datasets.
2. **Compare a small number of candidate models** — not all at once.
3. **Select models based on measured results, not marketing claims.**
4. **Model evaluation reports** documenting results and decisions.

---

## 19. Threat Model

### Potential Threats and Countermeasures:

| Threat | Description | Countermeasure |
|--------|-------------|----------------|
| Unauthorized Access | Unauthorized user access to data or functions | Strong authentication, RBAC, least privilege, MFA for high-privilege users. |
| Data Leakage Between Tenants | One tenant accessing another tenant's data | Tenant isolation at database and query level, tenant isolation tests. |
| Prompt Injection | Manipulating AI inputs to execute unwanted actions | Input validation, prompt sanitization, output validation, treat inputs as untrusted. |
| Platform Vulnerability Exploitation | Vulnerabilities in NexGuard code itself | Code review, API security tests, dependency management, regular security updates. |
| Secret Leakage | Leakage of passwords, API keys, encryption tokens | Secrets management, secure environment variables, sensitive data encryption. |
| Denial of Service | Flooding the platform with requests | Rate limiting, asynchronous processing for heavy tasks. |
| Scan Result Tampering | Modifying results from external scanning tools | Result verification, result signing where possible, audit logging. |
| Unauthorized Physical Device Access | Unauthorized access to sensor devices | Device authentication, MQTT over TLS encryption, heartbeat monitoring. |

### Security Assumptions:

- All scans and penetration tests are authorized, scoped, and logged.
- AI inputs are untrusted and require verification.
- Models do not have unrestricted shell, network, or autonomous exploitation access.
- Code changes require human review and approval before implementation.

---

## 20. MVP Definition (Minimum Viable Product)

### MVP Scope (Phase 1 — Cyber Foundation):

| Feature | MVP Status |
|---------|------------|
| Authentication and Authorization (JWT/RBAC) | ✅ |
| Tenant Management and Data Isolation | ✅ |
| Basic Cyber Asset Inventory | ✅ |
| Database Migrations (Alembic) | ✅ |
| Docker Environment | ✅ |
| API Standards and OpenAPI Documentation | ✅ |
| Basic Audit Logging | ✅ |
| Network Discovery (Nmap) | ❌ (Phase 2) |
| Vulnerability Scanning (OpenVAS) | ❌ (Phase 2) |
| Network Penetration Testing | ❌ (Phase 3) |
| Web Application and API Testing | ❌ (Phase 4) |
| AI Analysis | ❌ (Phase 5) |
| Risk Management and GRC | ❌ (Phase 6) |
| SOC and Wazuh | ❌ (Phase 7) |
| Physical Security Platform | ❌ (Phase 8) |
| Cyber-Physical Integration | ❌ (Phase 9) |

### MVP Acceptance Criteria:

- Users can log in, view assets, and manage basic assets.
- Administrators can manage users, roles, and tenants.
- All API endpoints are documented via OpenAPI/Swagger.
- Database supports migrations via Alembic.
- Environment runs via Docker Compose.
- Unit and integration tests pass for core functions.

---

## 21. Development Roadmap

| Phase | Name | Focus | Key Deliverables |
|-------|------|-------|------------------|
| Phase 0 | Requirements and Architecture | Requirements, architecture, threat model, MVP scope | This document |
| Phase 1 | Cyber Foundation | Project structure, authentication, RBAC, tenants, auditing, asset inventory, migrations, Docker | Working base platform |
| Phase 2 | Network Discovery and Vulnerability Assessment | Nmap, network discovery, target management, scan scopes, OpenVAS, scan jobs, result ingestion, normalization, CVE/CVSS, vulnerability reports | Vulnerability management working |
| Phase 3 | Network Penetration Testing Management | Penetration test projects, authorization, target scope, execution records, evidence, finding validation, risk classification, reports, remediation, retesting | Network penetration testing working |
| Phase 4 | Web Application and API Testing | Application and API inventory, web testing projects, Burp Suite integration, manual findings, evidence, reports, remediation, retesting | Web application testing working |
| Phase 5 | AI-Powered Web Security Analysis | Model research, benchmarking, model adapter layer, code analysis, test planning, finding analysis, false-positive triage, CWE/OWASP mapping, remediation assistant, human review, evaluation reports | AI analysis working |
| Phase 6 | Risk Engine and GRC | Risk calculation, risk register, company security profile, standards and controls library, AI policy generator, control mapping, evidence management, compliance assessments, gap analysis, corrective actions, audit reports | GRC working |
| Phase 7 | SOC and Wazuh Integration | Wazuh integration, alert collection, normalization, MITRE mapping, enrichment, incident management, investigation timelines, risk-based prioritization, response workflows | SOC working |
| Phase 8 | Physical Security Platform | Physical asset inventory, ESP32 prototypes, device registration, device authentication, edge gateway, MQTT communication, telemetry ingestion, tamper detection, physical event and incident management, physical dashboard | Physical security platform working |
| Phase 9 | Cyber-Physical Integration | Secure service communication, asset mapping, event exchange, event correlation, unified incident management, response and approval workflows, reliability and retry | Integration working |
| Phase 10 | Testing, Hardening, and Deployment | Unit tests, integration tests, end-to-end tests, API security tests, tenant isolation tests, performance evaluation, AI evaluation, security hardening, backup and recovery, deployment, documentation, demonstration scenarios | Product ready for deployment |

---

## 22. Team Work Breakdown

| Role | Responsibilities |
|------|-----------------|
| CTO / Principal Architect | Architectural decisions, threat model, API standards, code review, technical guidance. |
| Backend Developer (Python/FastAPI) | API endpoint development, business logic, external tool integration, database, migrations. |
| Frontend Developer (Vue.js 3/TypeScript) | User interface development, dashboards, forms, data display. |
| AI Security Engineer | Model research, model adapter layer, prompt management, RAG, model evaluation, remediation assistance. |
| DevSecOps Engineer | Docker, deployment, CI/CD, security monitoring, secrets management, backup and recovery. |
| QA / Test Engineer | Unit tests, integration tests, end-to-end tests, API security tests, tenant isolation tests. |
| Technical Writer | Documentation, user guide, deployment guide, architecture reports. |

---

## 23. Phase 1 Detailed Implementation Plan

### Objective:
Establish the Cyber Security platform foundation with authentication, RBAC, tenant management, asset inventory, and database migrations.

### Tasks:

#### Task 1.1: Project Structure and Environment Setup
- Create project folder structure (backend, frontend, Docker).
- Create `docker-compose.yml` for the development environment.
- Create `requirements.txt` for backend dependencies.
- Create `package.json` for frontend dependencies.
- Set up environment variables (`.env.example`).

#### Task 1.2: Database Setup and Migrations
- Set up PostgreSQL via Docker.
- Configure SQLAlchemy and Alembic.
- Create Tenant model.
- Create User model.
- Create Role model.
- Create Permission model.
- Create initial database migrations.

#### Task 1.3: Authentication and Authorization
- Implement JWT-based login.
- Implement RBAC with roles and permissions.
- Middleware for token and permission verification.
- Session management and expiration.
- Test authentication endpoints.

#### Task 1.4: Tenant Management
- API for creating, viewing, updating, and deleting tenants.
- API for inviting users to join a tenant.
- Middleware for tenant data isolation.
- Test tenant isolation.

#### Task 1.5: Cyber Asset Inventory
- Cyber Asset model with fields: name, type, classification, criticality, ownership, exposure information, relationships.
- API for asset management (CRUD).
- Link assets to tenants.
- Test asset management.

#### Task 1.6: Audit Logging
- Audit Log model with fields: user, action, resource, timestamp, IP address.
- Middleware for automatic action logging.
- API for viewing audit logs (authorized roles only).

#### Task 1.7: API Documentation and Development Standards
- Document all API endpoints via OpenAPI/Swagger (automatic from FastAPI).
- Coding standards (PEP 8, type hints).
- Folder structure and patterns (Clean Architecture).

#### Task 1.8: Testing and Verification
- Unit tests for authentication endpoints.
- Integration tests for asset and tenant management.
- Tenant isolation tests.
- Run all tests and verify success.

#### Task 1.9: Documentation and Handoff
- Document project structure and how to run.
- Development environment setup guide.
- Project status summary and handoff to next phase.

### Deliverables:

1. Working project structure with Docker Compose.
2. PostgreSQL database with Alembic migrations.
3. API endpoints for authentication, RBAC, tenants, and assets.
4. Basic frontend for asset viewing and user management.
5. API documentation via Swagger UI.
6. Passing tests for core functions.
7. Setup and operation documentation.

### Time Estimates:

- Task 1.1–1.2: 3–4 days
- Task 1.3–1.4: 4–5 days
- Task 1.5–1.6: 3–4 days
- Task 1.7–1.9: 2–3 days
- **Total estimated: 12–16 days**

---

## Next Steps

After reviewing and approving this architecture package, the first concrete implementation task is:

**Start Phase 1 — Cyber Foundation:**
1. Set up project structure and folders.
2. Set up Docker Compose with PostgreSQL and FastAPI.
3. Implement Tenant, User, and Role models with Alembic migrations.
4. Implement JWT authentication and RBAC.
5. Implement basic Cyber Asset Inventory.

Would you like me to start implementing Task 1.1 (Project Structure and Environment Setup) now?

---

## Project Status & Handoff Summary

| Item | Status |
|------|--------|
| Phase 0 — Requirements and Architecture | ✅ Complete (this document) |
| Phase 1 — Cyber Foundation | ⏳ Pending — ready to start |
| Phases 2–10 | ⏳ Pending — not started |
| Code implemented | ❌ None yet (empty workspace) |
| Architectural decisions | ✅ Documented in this document |
| Technology stack | ✅ Defined and justified |
| Threat model | ✅ Documented |
| MVP scope | ✅ Defined |

### Assumptions Made:

- PostgreSQL for all three databases (independent per platform).
- FastAPI for backend, Vue.js 3 for frontend.
- Docker/Docker Compose for deployment.
- Nmap for network discovery, OpenVAS for vulnerability scanning.
- Wazuh as the initial SIEM.
- ESP32 for physical devices.
- MQTT over TLS for physical device messaging.
- Open-weight AI models (under evaluation).
- English for all technical explanations, code, and professional documentation.

### Dependencies:

- Phase 1 depends on approval of this document.
- Phase 2 depends on completion of Phase 1 (authentication, RBAC, tenants, assets).
- Phases 3–10 depend on previous phases according to the roadmap sequence.

---

*End of NexGuard Project Initiation and Architecture Package.*