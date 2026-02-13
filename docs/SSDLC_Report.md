# SSDLC Report — RSA Encryption REST Service

## Secure Software Development Lifecycle (SSDLC) Case Study

**System:** RESTful Web Service for RSA-Based File Encryption  
**Author:** Senior Security Engineer  
**Date:** February 2026  
**Prototype Language:** Python (FastAPI)

---

## Table of Contents

1. [Question 1: Security Requirements Engineering](#question-1-security-requirements-engineering)
2. [Question 2: Threat Modeling and Risk Assessment](#question-2-threat-modeling-and-risk-assessment)
3. [Question 3: Secure Software Architecture & Design](#question-3-secure-software-architecture--design)
4. [Question 4: Authentication & Authorization](#question-4-authentication--authorization)
5. [Question 5: Secure Implementation and Code Assurance](#question-5-secure-implementation-and-code-assurance)
6. [Question 6: Security Testing, Validation, and Compliance](#question-6-security-testing-validation-and-compliance)
7. [Question 7: Secure Deployment, Operations, and Incident Response](#question-7-secure-deployment-operations-and-incident-response)
8. [Question 8: Maintenance, Evolution, and Cryptographic Agility](#question-8-maintenance-evolution-and-cryptographic-agility)

---

## Question 1: Security Requirements Engineering

### 1a) Functional, Non-Functional, and Security Requirements

#### Functional Requirements (FR)

| ID | Requirement | Priority |
|------|-----------------------------------------------|----------|
| FR-1 | Users SHALL register with email and password | Must |
| FR-2 | Users SHALL authenticate via JWT tokens | Must |
| FR-3 | Users SHALL upload files via REST API (multipart/form-data) | Must |
| FR-4 | Users SHALL encrypt uploaded files using RSA-based hybrid encryption | Must |
| FR-5 | Users SHALL download original or encrypted files | Must |
| FR-6 | Authorised users SHALL decrypt encrypted files | Must |
| FR-7 | Users SHALL generate, list, and revoke RSA key pairs | Must |
| FR-8 | Each file SHALL have an integrity hash (SHA-256) | Must |
| FR-9 | Users SHALL be able to delete files securely | Should |
| FR-10 | The system SHALL maintain an audit log of all security-relevant events | Must |

#### Non-Functional Requirements (NFR)

| ID | Requirement | Priority |
|-------|-----------------------------------------------|----------|
| NFR-1 | The system SHALL handle ≥100 concurrent users | Must |
| NFR-2 | File upload limit SHALL be configurable (default: 50 MB) | Must |
| NFR-3 | API response time SHALL be ≤2 seconds for files up to 10 MB | Should |
| NFR-4 | The system SHALL be deployable as a Docker container | Must |
| NFR-5 | The system SHALL support horizontal scaling | Should |
| NFR-6 | 99.9% uptime availability target | Should |
| NFR-7 | All data at rest SHALL be encrypted | Must |

#### Security Requirements (SR)

| ID | Requirement | Mapped Control | Priority |
|------|-----------------------------------------------|----------------|----------|
| SR-1 | All network communication SHALL use TLS 1.2+ | OWASP ASVS V9.1 | Must |
| SR-2 | Passwords SHALL be hashed with bcrypt (cost ≥12) | NIST SP 800-63B | Must |
| SR-3 | RSA keys SHALL be ≥2048 bits (4096 recommended) | NIST SP 800-57 | Must |
| SR-4 | RSA encryption SHALL use OAEP padding (SHA-256) — PKCS#1 v1.5 PROHIBITED | NIST SP 800-56B | Must |
| SR-5 | Symmetric encryption SHALL use AES-256-GCM (authenticated encryption) | NIST SP 800-38D | Must |
| SR-6 | Private keys SHALL be encrypted at rest with passphrase-derived keys | OWASP ASVS V6.2 | Must |
| SR-7 | Multi-tenant isolation SHALL prevent cross-tenant data access | OWASP ASVS V4.2 | Must |
| SR-8 | Role-based access control (RBAC) SHALL enforce least privilege | OWASP ASVS V4.1 | Must |
| SR-9 | JWT tokens SHALL expire (access: 30 min, refresh: 7 days) | OWASP ASVS V3.5 | Must |
| SR-10 | Rate limiting SHALL be enforced (60 requests/minute/IP) | OWASP ASVS V11.1 | Must |
| SR-11 | All file uploads SHALL be validated (type, size, name) | OWASP ASVS V12.1 | Must |
| SR-12 | Input validation SHALL prevent injection attacks | OWASP ASVS V5 | Must |
| SR-13 | Security headers SHALL be present on all responses | OWASP ASVS V14.4 | Must |
| SR-14 | An immutable audit log SHALL record all security events | ISO 27001 A.12.4 | Must |
| SR-15 | Account lockout after 5 failed login attempts | NIST SP 800-63B | Must |

### 1b) Conflicting Requirements and Prioritization

| Conflict | Trade-off | Resolution |
|---|---|---|
| **Performance vs. Cryptographic Strength** | RSA-4096 is ~8× slower than RSA-2048 for key generation. AES-256-GCM adds ~5% overhead over AES-128. | **Prioritize security.** Use RSA-4096 as default (key generation is infrequent). Use AES-256-GCM — the performance difference is negligible for file sizes under 50 MB. Use hybrid encryption so RSA only wraps a 32-byte AES key. |
| **Usability vs. Password Complexity** | NIST SP 800-63B requires ≥8 characters; we enforce ≥12. Users may find this inconvenient. | **Prioritize security.** Passwords protect encryption key passphrases. Provide clear error messages and consider passphrase-based alternatives in future. |
| **Availability vs. Account Lockout** | Lockout after 5 attempts protects against brute force but can be used for DoS against legitimate users. | **Balanced approach.** Implement lockout with administrative unlock. Log all lockouts. Consider CAPTCHA or exponential backoff as future enhancement. |
| **Auditability vs. Privacy** | Detailed audit logs may contain PII (IP addresses, email). GDPR requires data minimization. | **Prioritize compliance.** Log only necessary data. Implement log retention policies. Redact sensitive fields. |
| **Scalability vs. Key Storage** | File-based key storage is simple but limits horizontal scaling. | **Accept residual risk for MVP.** Document migration path to HSM / Vault. The prototype uses file-based storage; production should use a dedicated secrets manager. |

### 1c) Mapping to Standards and Frameworks

| Requirement Area | Standard / Framework | Specific Section |
|---|---|---|
| Authentication | NIST SP 800-63B | Digital Identity Guidelines — Authentication |
| Authentication | OWASP ASVS v4.0 | V2: Authentication Verification |
| Session Management | OWASP ASVS v4.0 | V3: Session Management Verification |
| Access Control | OWASP ASVS v4.0 | V4: Access Control Verification |
| Input Validation | OWASP ASVS v4.0 | V5: Validation, Sanitization, and Encoding |
| Cryptography | NIST SP 800-57 Part 1 | Recommendation for Key Management |
| Cryptography | NIST SP 800-56B Rev 2 | RSA Key Transport Schemes |
| Cryptography | NIST SP 800-38D | Recommendation for GCM Mode |
| Cryptography | OWASP ASVS v4.0 | V6: Stored Cryptography Verification |
| File Handling | OWASP ASVS v4.0 | V12: Files and Resources Verification |
| Communications | OWASP ASVS v4.0 | V9: Communications Verification |
| Configuration | OWASP ASVS v4.0 | V14: Configuration Verification |
| Logging & Monitoring | ISO/IEC 27001:2022 | A.12.4: Logging and Monitoring |
| Logging & Monitoring | NIST SP 800-92 | Guide to Computer Security Log Management |
| Risk Management | ISO/IEC 27005:2022 | Information Security Risk Management |
| Secure Development | NIST SSDF v1.1 | Secure Software Development Framework |
| Data Protection | GDPR Article 32 | Security of Processing |

---

## Question 2: Threat Modeling and Risk Assessment

### 2a) STRIDE Threat Modeling

The system is decomposed into the following components for STRIDE analysis:

**Data Flow Diagram Components:**
1. External Client (browser/API consumer)
2. TLS Termination (Nginx reverse proxy)
3. API Gateway (FastAPI application)
4. Authentication Service (JWT handler)
5. Authorization Service (RBAC engine)
6. Encryption Service (RSA + AES-GCM)
7. File Storage (disk-based)
8. Key Storage (encrypted PEM files)
9. Database (SQLite/PostgreSQL)
10. Audit Log Store

**Trust Boundaries:**
- TB1: Internet ↔ Reverse Proxy (untrusted → DMZ)
- TB2: Reverse Proxy ↔ Application (DMZ → application zone)
- TB3: Application ↔ Database (application → data zone)
- TB4: Application ↔ Key Storage (application → secrets zone)

| STRIDE Category | Threat | Target Component | Mitigation |
|---|---|---|---|
| **Spoofing** | Attacker forges JWT token | Authentication Service | JWT signed with HMAC-SHA256; JTI-based revocation; short expiry (30 min) |
| **Spoofing** | Credential stuffing attack | Login endpoint | Account lockout after 5 attempts; rate limiting; bcrypt cost factor 12 |
| **Tampering** | Modified ciphertext goes undetected | Encryption Service | AES-GCM authentication tag verifies integrity; any modification is detected |
| **Tampering** | Database record modification | Database | Input parameterization via ORM; integrity hash on files (SHA-256) |
| **Repudiation** | User denies performing an action | Audit Log | Immutable audit log with timestamp, user ID, IP, action, and outcome |
| **Information Disclosure** | Private key exfiltration | Key Storage | Private keys encrypted at rest with passphrase (PBKDF2 + AES); memory wiped after use (best-effort) |
| **Information Disclosure** | TLS downgrade / MITM | Network | TLS 1.2+ enforced; HSTS with preload; strong cipher suites only |
| **Information Disclosure** | Error messages leak internals | API Gateway | Generic error messages; stack traces disabled in production; no server version headers |
| **Denial of Service** | Large file upload flood | File Upload | Max file size enforced (50 MB); rate limiting (60/min/IP); resource limits in Docker |
| **Denial of Service** | CPU exhaustion via many RSA operations | Encryption Service | Rate limiting per user; RSA only wraps 32-byte key (fast); resource caps |
| **Elevation of Privilege** | IDOR — user accesses another user's files | Authorization | Resource ownership checks; tenant isolation; fail-secure deny-by-default |
| **Elevation of Privilege** | JWT claim manipulation | Authentication | JWT signature verification; server-side role lookup; no client-side trust |

### 2b) Five Realistic Threat Scenarios

#### Threat 1: Insider Threat — Malicious Administrator
**Scenario:** A system administrator with database access extracts user credentials and private key passphrases from the database.
**Attack Vector:** Direct database access → credential theft → impersonation.
**Likelihood:** Medium | **Impact:** Critical
**Mitigation:** Passwords hashed with bcrypt (irreversible). Private keys encrypted with user-supplied passphrases (not stored in DB). Admin access requires MFA. Database access audited. Principle of least privilege for ops team.
**Residual Risk:** A determined insider with root access to both database and file system could potentially access encrypted private keys, but cannot decrypt them without user passphrases (which are never stored).

#### Threat 2: Supply-Chain Attack — Compromised Dependency
**Scenario:** A malicious update to a Python package (e.g., `cryptography`, `PyJWT`) introduces a backdoor that exfiltrates encryption keys.
**Attack Vector:** Dependency update → malicious code injection → key exfiltration.
**Likelihood:** Low–Medium | **Impact:** Critical
**Mitigation:** Pin all dependency versions in `requirements.txt`. Use `pip audit` and `safety` for vulnerability scanning. Verify package checksums. Use private PyPI mirror with approval gates. Implement Software Bill of Materials (SBOM). Container image scanning with Trivy/Grype.
**Residual Risk:** Zero-day supply-chain attacks are difficult to detect pre-release. Mitigated by monitoring outbound network connections and using allowlist-based egress filtering.

#### Threat 3: Padding Oracle Attack
**Scenario:** An attacker exploits error messages from the decryption endpoint to perform a chosen-ciphertext attack, recovering plaintext without the key.
**Attack Vector:** Repeated API calls with modified ciphertext → error oracle → plaintext recovery.
**Likelihood:** Low (mitigated by design) | **Impact:** Critical
**Mitigation:** RSA-OAEP padding (not PKCS#1 v1.5) eliminates padding oracle attacks. AES-GCM returns a single generic error for any decryption failure (wrong key, tampered data, malformed input). No distinguishable error codes. Rate limiting prevents high-volume oracle attempts.
**Residual Risk:** Minimal. OAEP is provably secure against adaptive chosen-ciphertext attacks under the RSA assumption.

#### Threat 4: Stolen JWT Token (Session Hijacking)
**Scenario:** An attacker intercepts a JWT access token via XSS, logs, or a compromised client and uses it to perform actions as the victim.
**Attack Vector:** Token theft → API impersonation.
**Likelihood:** Medium | **Impact:** High
**Mitigation:** Short-lived access tokens (30 minutes). Tokens include JTI for revocation. HTTPS-only transmission. Security headers prevent XSS. Token not logged. Logout endpoint revokes tokens. Refresh token rotation.
**Residual Risk:** If a token is stolen within its 30-minute window, it can be used until expiry or revocation. Mitigated by anomaly detection (IP/UA change monitoring) in future iteration.

#### Threat 5: Unauthorized Cross-Tenant Data Access (Horizontal Privilege Escalation)
**Scenario:** User A modifies the `file_id` parameter in an API call to access User B's files (IDOR attack).
**Attack Vector:** Manipulated API request → bypassed authorization → data exfiltration.
**Likelihood:** Medium (common vulnerability) | **Impact:** High
**Mitigation:** Every resource access checks: (1) tenant isolation (token's `tenant_id` must match resource's `tenant_id`), (2) resource ownership (token's `sub` must match resource's `owner_id` unless admin within same tenant). UUIDs used for IDs (not sequential integers). Authorization logic in `rbac.py` is centralized and consistently applied.
**Residual Risk:** Logic bugs in authorization code. Mitigated by comprehensive integration tests and security testing.

### 2c) Qualitative Risk Assessment

| # | Threat | Likelihood | Impact | Risk Level | Justification |
|---|--------|-----------|--------|------------|---------------|
| 1 | Insider admin compromise | Medium | Critical | **High** | Database access grants visibility into metadata. Bcrypt and encrypted keys are strong mitigations, but insider threats have historical precedence. |
| 2 | Supply-chain dependency attack | Low–Medium | Critical | **High** | Low probability due to pinning/scanning, but critical impact (full key compromise) elevates overall risk. SolarWinds/event-stream precedents. |
| 3 | Padding oracle attack | Low | Critical | **Medium** | OAEP padding eliminates the attack vector. Risk remains medium due to the catastrophic impact if any implementation flaw exists. |
| 4 | JWT token theft | Medium | High | **High** | Tokens traversing networks are inherently at risk. Short expiry and revocation reduce window but don't eliminate it. |
| 5 | IDOR / cross-tenant access | Medium | High | **High** | Common in multi-tenant systems. Centralized RBAC and tenant isolation checks reduce it, but logic bugs remain a risk. |

### 2d) Mitigations and Residual Risk Summary

| Threat | Primary Mitigation | Secondary Mitigation | Residual Risk |
|---|---|---|---|
| Insider threat | Bcrypt hashing; encrypted private keys | MFA for admin; DB access auditing; separation of duties | Root-level insider with sustained access |
| Supply-chain attack | Dependency pinning; vulnerability scanning | SBOM; private PyPI; egress filtering | Zero-day in trusted package |
| Padding oracle | OAEP padding; generic error responses | Rate limiting; AES-GCM auth tag | Implementation bugs in crypto library (low) |
| Token theft | Short-lived tokens; HTTPS; revocation | Security headers; XSS prevention | 30-minute exploitation window |
| IDOR / cross-tenant | Centralized RBAC; ownership checks | UUID-based IDs; integration tests | Authorization logic bugs |

---

## Question 3: Secure Software Architecture & Design

### 3a) Secure System Architecture

```
┌──────────────────────────────────────────────────────────────────────┐
│                        INTERNET (Untrusted)                         │
└──────────────────────────┬───────────────────────────────────────────┘
                           │ HTTPS (TLS 1.2+)
              ─────────────┼───────────── TB1: Network Boundary
                           ▼
┌──────────────────────────────────────────────────────────────────────┐
│   NGINX REVERSE PROXY (DMZ)                                         │
│   • TLS termination          • Rate limiting (60 req/min/IP)        │
│   • Security headers         • Request size limiting (50MB)         │
│   • HSTS enforcement         • HTTP → HTTPS redirect               │
└──────────────────────────┬───────────────────────────────────────────┘
                           │ HTTP (internal)
              ─────────────┼───────────── TB2: Application Boundary
                           ▼
┌──────────────────────────────────────────────────────────────────────┐
│   FASTAPI APPLICATION                                                │
│   ┌──────────────┐  ┌──────────────┐  ┌──────────────┐              │
│   │  Middleware   │  │  Auth Layer  │  │  API Routes  │              │
│   │  • Sec Hdrs   │  │  • JWT       │  │  • /auth/*   │              │
│   │  • Logging    │  │  • RBAC      │  │  • /files/*  │              │
│   │  • Req ID     │  │  • Tenant    │  │  • /keys/*   │              │
│   └──────┬───────┘  └──────┬───────┘  └──────┬───────┘              │
│          │                 │                  │                       │
│   ┌──────▼─────────────────▼──────────────────▼───────┐              │
│   │              SERVICE LAYER                         │              │
│   │  ┌─────────────────┐  ┌─────────────────────┐     │              │
│   │  │  RSA Encryption  │  │  Secure File Store  │     │              │
│   │  │  Service          │  │  Service             │     │              │
│   │  │  • Hybrid RSA+AES│  │  • UUID filenames   │     │              │
│   │  │  • OAEP padding  │  │  • SHA-256 integrity│     │              │
│   │  │  • AES-256-GCM   │  │  • Path traversal   │     │              │
│   │  └────────┬─────────┘  │    protection        │     │              │
│   │           │             └─────────┬───────────┘     │              │
│   └───────────┼───────────────────────┼─────────────────┘              │
└───────────────┼───────────────────────┼──────────────────────────────┘
                │                       │
   ─────────────┼───────────────────────┼───── TB3: Data Boundary
                ▼                       ▼
┌──────────────────────┐  ┌──────────────────────────────┐
│   KEY STORAGE        │  │   FILE STORAGE               │
│   (Encrypted PEMs)   │  │   /<tenant_id>/<uuid>.ext    │
│   /data/keys/        │  │   /data/uploads/             │
│   /<owner>/<key_id>/ │  │   /data/encrypted/           │
└──────────────────────┘  └──────────────────────────────┘
                │
   ─────────────┼───────────── TB4: Secrets Boundary
                ▼
┌──────────────────────┐
│   DATABASE           │
│   (User, File meta,  │
│    Audit Logs)       │
└──────────────────────┘
```

**Trust Boundaries Identified:**

| ID | Boundary | Significance |
|----|----------|-------------|
| TB1 | Internet ↔ Reverse Proxy | All external input is untrusted. TLS terminates here. |
| TB2 | Reverse Proxy ↔ Application | Internal traffic; proxy headers must be validated. |
| TB3 | Application ↔ Data Storage | File paths must be validated to prevent traversal. |
| TB4 | Application ↔ Secrets/Keys | Cryptographic material must never leak to other zones. |

**Attack Surfaces:**

| Surface | Risk | Mitigation |
|---------|------|------------|
| Public REST API endpoints | Injection, brute force, DoS | Input validation, rate limiting, authentication |
| File upload endpoint | Path traversal, file bomb, malware | Filename sanitization, size limits, UUID storage |
| JWT tokens in transit | Token theft, MITM | TLS enforcement, short expiry, HSTS |
| Key storage on disk | Key exfiltration | Encrypted private keys, restricted file permissions |
| Database | SQL injection, data breach | ORM parameterization, encrypted at rest |
| Docker container | Container escape, privilege escalation | Non-root user, read-only filesystem, resource limits |

### 3b) Security Principles Applied

#### Least Privilege
- **Code:** `rbac.py` defines granular permissions per role. Users can only encrypt/decrypt; admins add user management; auditors get read-only access to logs.
- **Infrastructure:** Docker container runs as non-root `appuser`. File permissions restricted per tenant directory. Database access limited to application service account.
- **API:** Each endpoint explicitly checks the minimum required permission before executing (e.g., `check_permission(token, Permission.FILE_ENCRYPT)`).

#### Defence-in-Depth
Multiple independent layers of security are implemented:

| Layer | Control |
|-------|---------|
| Network | TLS 1.2+, HSTS, strong cipher suites |
| Transport | Nginx rate limiting, request size limits |
| Application | Security headers middleware (OWASP headers) |
| Authentication | JWT with expiry, JTI revocation, bcrypt passwords |
| Authorization | RBAC + tenant isolation + resource ownership checks |
| Input Validation | Validated at API boundary (Pydantic) AND service layer (validators.py) |
| Cryptography | OAEP padding, AES-GCM authenticated encryption, CSPRNG |
| Storage | UUID filenames, path traversal protection, integrity hashes |
| Logging | Structured audit trail, sensitive data scrubbing |
| Deployment | Non-root container, read-only filesystem, resource limits |

If any single layer fails, other layers continue to provide protection.

#### Fail-Secure
- **Authorization:** `check_permission()` raises HTTP 403 on ANY failure — the default is deny. There is no "allow" fallback.
- **Cryptography:** AES-GCM decryption fails the entire operation if the authentication tag doesn't match — no partial plaintext is returned.
- **JWT:** Invalid, expired, or revoked tokens result in HTTP 401. Unknown token types are rejected.
- **Errors:** Production mode disables Swagger UI and returns generic error messages. Stack traces are never exposed.
- **File Access:** Path traversal detection raises `PermissionError` immediately — the file is never opened.

#### Separation of Concerns
The codebase is structured into isolated modules:
- `auth/` — Authentication and authorization (JWT, RBAC, models)
- `crypto/` — Cryptographic operations (RSA, key management)
- `api/` — HTTP routing and middleware
- `storage/` — File persistence
- `utils/` — Cross-cutting concerns (logging, validation)

This separation ensures cryptographic logic is never entangled with HTTP handling, reducing the probability of security bugs.

### 3c) Architectural Trade-offs

| Decision | Scalability Impact | Maintainability Impact | Security Impact |
|----------|-------------------|----------------------|-----------------|
| File-based key storage | Limits horizontal scaling (stateful) | Simple to understand and debug | Keys encrypted at rest; production should use Vault/HSM |
| SQLite database | Single-writer limitation | Zero-config for development | Adequate for prototype; PostgreSQL for production |
| Hybrid RSA+AES approach | Excellent — file size not limited by RSA modulus | Slightly more complex than pure RSA | Industry best practice; enables large file encryption |
| JWT (stateless auth) | Excellent — no session store needed | Token revocation requires tracking JTIs | Short expiry + revocation list mitigates token theft |
| Monolithic FastAPI app | Moderate scaling via replicas | Single codebase, easy to develop | Smaller attack surface than microservices |
| Sync file I/O with async API | Potential bottleneck for large files | Simpler code | No security impact; async file I/O optional future enhancement |

---

## Question 4: Authentication & Authorization

### 4a) Authentication and Authorization Model

#### Multi-Tenant Authentication Architecture

```
Client Request
       │
       ▼
┌─────────────────────┐
│  1. TLS Validation   │  (Nginx: certificate verification)
└──────────┬──────────┘
           ▼
┌─────────────────────┐
│  2. Rate Limiting    │  (60 req/min/IP via Nginx + slowapi)
└──────────┬──────────┘
           ▼
┌─────────────────────┐
│  3. JWT Extraction   │  (Authorization: Bearer <token>)
│     & Validation     │  - Signature verification (HMAC-SHA256)
│                      │  - Expiry check
│                      │  - JTI revocation check
│                      │  - Token type validation
└──────────┬──────────┘
           ▼
┌─────────────────────┐
│  4. Permission Check │  (RBAC: role → permissions mapping)
│                      │  - check_permission(token, required_perm)
└──────────┬──────────┘
           ▼
┌─────────────────────┐
│  5. Tenant Isolation │  (token.tenant_id == resource.tenant_id)
│     Check            │
└──────────┬──────────┘
           ▼
┌─────────────────────┐
│  6. Resource Owner   │  (token.sub == resource.owner_id OR admin)
│     Validation       │
└──────────┬──────────┘
           ▼
       Authorized
```

**Authentication Details:**

| Property | Implementation |
|----------|---------------|
| Credential storage | bcrypt hash (cost factor 12), never plaintext |
| Token format | JWT (RFC 7519) |
| Token signing | HMAC-SHA256 |
| Access token lifetime | 30 minutes |
| Refresh token lifetime | 7 days |
| Token claims | `sub` (user_id), `tenant_id`, `role`, `exp`, `iat`, `jti`, `type` |
| Token revocation | JTI-based revocation set (in-memory; Redis for production) |
| Password policy | ≥12 chars, uppercase, lowercase, digit, special char (NIST SP 800-63B) |
| Account lockout | After 5 failed attempts (logged and audited) |

**Authorization Model (RBAC):**

| Role | Permissions | Scope |
|------|------------|-------|
| `admin` | All operations including user management | Within own tenant |
| `user` | File upload/download/encrypt/decrypt, key generation/listing | Own resources only |
| `auditor` | Read-only audit logs, key listing | Within own tenant |

### 4b) Authorization Failure Analysis

#### Horizontal Privilege Escalation Risks

| Risk | Attack Vector | Mitigation | Code Reference |
|------|--------------|------------|----------------|
| **IDOR on file_id** | User A sends `GET /files/{file_id_of_user_B}` | `enforce_resource_ownership()` checks `token.sub == record.owner_id` | `rbac.py`, `routes_files.py` |
| **Cross-tenant key access** | User in Tenant A tries key_id from Tenant B | Keys stored under `/<owner_id>/<key_id>/` — user can only access own path | `key_manager.py` |
| **JWT claim tampering** | Attacker modifies `role` or `tenant_id` in JWT | JWT signature verification — any modification invalidates the token | `jwt_handler.py` |
| **Mass assignment** | Attacker sends `{"role": "admin"}` in registration | Role determined server-side (first user = admin, others = user); client input ignored | `routes_auth.py` |
| **Token reuse after logout** | Attacker uses stolen token after victim logs out | JTI-based revocation; revoked tokens are rejected | `jwt_handler.py` |

#### Vertical Privilege Escalation Risks

| Risk | Attack Vector | Mitigation |
|------|--------------|------------|
| User → Admin | Modified JWT claims | Signature verification prevents claim tampering |
| Auditor → User | Direct API calls to restricted endpoints | Permission check runs BEFORE any business logic |
| Anonymous → Authenticated | Missing auth header | `HTTPBearer(auto_error=True)` rejects requests without `Authorization` header |

### 4c) Access Control Validation and Testing

| Lifecycle Phase | Validation Activity | Tool / Technique |
|-----------------|---------------------|------------------|
| **Requirements** | Define permission matrix for all roles × all endpoints | Requirements traceability matrix |
| **Design** | Architecture review of RBAC implementation | Threat modeling; design review |
| **Implementation** | Centralised authorization in `rbac.py` (single enforcement point) | Code review; static analysis |
| **Unit Testing** | Test every role × permission combination | `test_auth.py::TestRBAC` — 8 test cases covering admin, user, auditor permissions |
| **Integration Testing** | Test full API flows with different roles | `test_api.py` — authenticated vs unauthenticated access |
| **Security Testing** | IDOR testing; privilege escalation attempts | `test_security.py` — automated; manual DAST with OWASP ZAP |
| **Penetration Testing** | External pen test covering auth/authz | Annual third-party assessment |
| **Production** | Audit log monitoring for authorization failures | Structured logging → SIEM alerts on repeated 403s |

**Code Reference — Authorization Test Example:**
```python
# From tests/test_auth.py
def test_resource_ownership_violation(self):
    """Non-owner, non-admin user must be denied."""
    token = self._make_token(role="user", user="user-1", tenant="t1")
    with pytest.raises(HTTPException) as exc_info:
        enforce_resource_ownership(token, "user-2", "t1")
    assert exc_info.value.status_code == 403
```

---

## Question 5: Secure Implementation and Code Assurance

### 5a) Advanced Secure Coding Practices

The following secure coding practices are implemented in the prototype:

#### 1. Hybrid Encryption Architecture (RSA + AES-GCM)
Direct RSA encryption is limited by key size (e.g., 446 bytes for RSA-4096). The prototype implements the industry-standard hybrid approach:
```python
# From src/crypto/rsa_service.py
aes_key = os.urandom(AES_KEY_SIZE)       # 32-byte CSPRNG key
nonce = os.urandom(GCM_NONCE_SIZE)       # 12-byte unique nonce
aesgcm = AESGCM(aes_key)
ciphertext = aesgcm.encrypt(nonce, plaintext, None)  # AES-256-GCM
encrypted_aes_key = public_key.encrypt(aes_key, OAEP_PADDING)  # RSA-OAEP
```

#### 2. OAEP Padding (Not PKCS#1 v1.5)
```python
_OAEP_PADDING = asym_padding.OAEP(
    mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
    algorithm=hashes.SHA256(),
    label=None,
)
```
PKCS#1 v1.5 is vulnerable to Bleichenbacher's attack. OAEP is provably secure against adaptive chosen-ciphertext attacks.

#### 3. Authenticated Encryption (AES-GCM)
AES-GCM provides both confidentiality and integrity. The authentication tag ensures tampered ciphertext is detected and rejected — no partial plaintext is ever returned.

#### 4. CSPRNG for All Random Values
```python
aes_key = os.urandom(AES_KEY_SIZE)   # Cryptographically secure
nonce = os.urandom(GCM_NONCE_SIZE)   # Unique per encryption
```
`os.urandom()` uses the OS CSPRNG (CryptGenRandom on Windows, getrandom on Linux).

#### 5. Key Material Handling
```python
# Best-effort memory cleanup (Python limitation)
aes_key = b"\x00" * AES_KEY_SIZE
```
While Python's garbage collector limits true secure memory erasure, we overwrite key material immediately after use.

#### 6. Constant-Time Operations
```python
# In file_store.py — integrity verification
import hmac
return hmac.compare_digest(actual_hash, expected_hash)
```
`hmac.compare_digest()` prevents timing side-channel attacks on hash comparisons.

#### 7. Input Validation at Multiple Layers
- **Layer 1 (API):** Pydantic models validate types, lengths, formats
- **Layer 2 (Service):** `validators.py` applies security-specific validation (path traversal, injection)
- **Layer 3 (Storage):** `_safe_path()` resolves and validates file paths before any I/O

#### 8. Secure Error Handling
```python
# Generic error for authentication failures
auth_error = HTTPException(
    status_code=status.HTTP_401_UNAUTHORIZED,
    detail="Invalid email or password",  # Generic — no user enumeration
)
```

#### 9. Sensitive Data Scrubbing in Logs
```python
_SENSITIVE_PATTERNS = re.compile(
    r"(password|secret|token|api[_-]?key|authorization|cookie|session)"
    r"\s*[=:]\s*\S+", re.IGNORECASE,
)
```

### 5b) Common Cryptographic Implementation Flaws

| Flaw | Root Cause | Impact | How This Prototype Addresses It |
|------|-----------|--------|-------------------------------|
| **Padding Oracle Attack** | Using PKCS#1 v1.5 padding with distinguishable error responses | Full plaintext recovery without the key | Uses RSA-OAEP exclusively; generic error messages for all decryption failures |
| **Improper Randomness** | Using `random.random()` or predictable seeds for keys/nonces | Key prediction; nonce reuse → confidentiality loss | All random values from `os.urandom()` (CSPRNG). Nonce generated per-encryption. |
| **Nonce Reuse (AES-GCM)** | Reusing a nonce with the same key in GCM mode | Forgery of authentication tags; confidentiality loss | Fresh random nonce generated per `encrypt_file()` call. Ephemeral AES key per file. |
| **ECB Mode Usage** | Using AES-ECB (no IV, deterministic encryption) | Pattern leakage in ciphertext | Uses AES-GCM exclusively. ECB is not available in the codebase. |
| **Small RSA Key Size** | Using RSA-1024 or RSA-512 | Factorable with modern hardware | Minimum 2048-bit enforced; 4096-bit default. Validated at key generation. |
| **Hardcoded Keys/Secrets** | Embedding keys in source code | Key exposure via source control | All secrets from environment variables. `.env.example` contains only templates. |
| **Improper Key Storage** | Storing private keys in plaintext on disk | Exfiltration by file system access | Private keys encrypted with passphrase-derived key (PBKDF2 + AES via `BestAvailableEncryption`). |
| **Missing Integrity Check** | Encrypting without authentication (e.g., AES-CBC without HMAC) | Ciphertext malleability → bit-flipping attacks | AES-GCM provides built-in authentication. SHA-256 hash for file integrity. |

### 5c) Secure Dependency Management and Supply-Chain Security

#### Dependency Security Controls

| Control | Implementation | SSDLC Phase |
|---------|---------------|-------------|
| **Version Pinning** | All packages pinned with exact versions in `requirements.txt` | Build |
| **Vulnerability Scanning** | `pip audit` and `safety check` in CI pipeline | Build, Test |
| **SBOM Generation** | `pip-licenses` and CycloneDX for SBOM | Build |
| **Dependency Minimization** | Only essential packages included; no unnecessary transitive deps | Design |
| **Private Registry** | Use private PyPI (e.g., AWS CodeArtifact) with approval gates | Build |
| **Hash Verification** | `pip install --require-hashes -r requirements.txt` | Build |
| **Automated Updates** | Dependabot / Renovate for automated PR creation with version bumps | Maintenance |
| **License Compliance** | License audit — reject GPL/AGPL for proprietary deployment | Design |

#### Supply-Chain Security in SSDLC Context

```
┌───────────────────┐    ┌───────────────────┐    ┌───────────────────┐
│  DESIGN PHASE     │───▶│  BUILD PHASE       │───▶│  DEPLOY PHASE     │
│                   │    │                    │    │                    │
│  • Dependency     │    │  • Pin versions    │    │  • Container       │
│    selection       │    │  • pip audit       │    │    image scan      │
│  • License audit  │    │  • Hash verify     │    │  • Egress filtering│
│  • Minimize deps  │    │  • SBOM generate   │    │  • Network policy  │
└───────────────────┘    └───────────────────┘    └───────────────────┘
```

**Static Analysis Integration:**
```bash
# CI pipeline commands for secure dependency management
pip audit                              # Check for known vulnerabilities
bandit -r src/ -f json -o bandit.json  # Python security linter
safety check -r requirements.txt       # Safety DB vulnerability check
```

---

## Question 6: Security Testing, Validation, and Compliance

### 6a) Comprehensive Security Testing Strategy

| SSDLC Phase | Testing Activity | Tool / Method | What It Catches |
|-------------|-----------------|---------------|-----------------|
| **Requirements** | Misuse case analysis | Manual review | Missing security requirements |
| **Design** | Architecture security review | STRIDE threat model | Design-level vulnerabilities |
| **Implementation** | Static Application Security Testing (SAST) | Bandit, Semgrep, CodeQL | Hardcoded secrets, insecure crypto, injection sinks |
| **Implementation** | Secure code review | Manual + PR review | Logic flaws, authorization bypasses |
| **Unit Testing** | Cryptographic correctness tests | pytest (`test_crypto.py`) | Encryption/decryption failures, tamper detection |
| **Unit Testing** | Authentication/authorization tests | pytest (`test_auth.py`) | Permission logic errors, token handling bugs |
| **Integration Testing** | API security tests | pytest + httpx (`test_api.py`) | End-to-end flow correctness |
| **Security Testing** | Input validation tests | pytest (`test_security.py`) | Path traversal, injection, timing attacks |
| **Dynamic Testing (DAST)** | API vulnerability scanning | OWASP ZAP, Burp Suite | Runtime vulnerabilities, header issues |
| **Penetration Testing** | Manual security assessment | External pen test team | Business logic flaws, chained attacks |
| **Dependency Scanning** | SCA (Software Composition Analysis) | pip audit, Trivy, Snyk | Known CVEs in dependencies |
| **Container Scanning** | Image vulnerability analysis | Trivy, Grype | OS-level vulnerabilities in container |
| **Compliance Testing** | OWASP ASVS verification | Manual + automated | Standard conformance gaps |
| **Regression Testing** | Security regression suite | CI/CD pipeline | Previously fixed vulnerabilities |

### 6b) Unit Testing and Static Analysis Demonstration

#### Unit Testing for Cryptographic Flaws

The test suite in `tests/test_crypto.py` covers critical cryptographic properties:

```python
# 1. Round-trip correctness
def test_encrypt_decrypt_roundtrip(self):
    """Encrypting and then decrypting should return the original data."""
    encrypted = rsa_service.encrypt_file(io.BytesIO(original), pub)
    decrypted = rsa_service.decrypt_file(encrypted, priv)
    assert decrypted == original

# 2. Tamper detection (GCM integrity)
def test_tamper_detection(self):
    """Modifying the ciphertext must cause decryption to fail."""
    tampered = bytearray(encrypted)
    tampered[-10] ^= 0xFF
    with pytest.raises(ValueError, match="tampered|failed"):
        rsa_service.decrypt_file(bytes(tampered), priv)

# 3. Wrong key rejection
def test_wrong_key_decryption(self):
    """Decryption with a different key pair must fail."""
    encrypted = rsa_service.encrypt_file(io.BytesIO(original), pub1)
    with pytest.raises(ValueError):
        rsa_service.decrypt_file(encrypted, priv2)  # Different key pair

# 4. Weak key size rejection
def test_reject_weak_key_size(self):
    """Key sizes below 2048 bits must be rejected."""
    with pytest.raises(ValueError, match="at least 2048"):
        key_manager.generate_key_pair(owner_id, passphrase, key_size=1024)
```

#### Unit Testing for API-Level Flaws

```python
# From tests/test_auth.py — RBAC enforcement
def test_check_permission_denies(self):
    """check_permission should raise 403 for unauthorized actions."""
    token = self._make_token(role="auditor")
    with pytest.raises(HTTPException) as exc_info:
        check_permission(token, Permission.FILE_ENCRYPT)
    assert exc_info.value.status_code == 403

# From tests/test_api.py — authentication enforcement
async def test_unauthenticated_access_denied(self, client):
    """Endpoints requiring auth should reject unauthenticated requests."""
    response = await client.get("/api/v1/keys")
    assert response.status_code in (401, 403)
```

#### Static Analysis Configuration

**Bandit** (Python security linter):
```bash
bandit -r src/ -ll -f screen
```
Detects: hardcoded passwords, insecure crypto usage (MD5/SHA1), `eval()`, `exec()`, insecure deserialization, improper TLS verification.

**Semgrep** rules for crypto-specific checks:
```yaml
rules:
  - id: no-pkcs1v15-padding
    patterns:
      - pattern: cryptography.hazmat.primitives.asymmetric.padding.PKCS1v15()
    message: "PKCS1v15 padding is vulnerable to padding oracle attacks. Use OAEP."
    severity: ERROR

  - id: no-ecb-mode
    patterns:
      - pattern: modes.ECB()
    message: "ECB mode is insecure. Use GCM or CBC with HMAC."
    severity: ERROR

  - id: no-random-module-for-crypto
    patterns:
      - pattern: random.random()
      - pattern: random.randint(...)
    message: "Use os.urandom() or secrets module for cryptographic randomness."
    severity: ERROR
```

### 6c) Compliance Influence on Testing and Documentation

| Compliance Requirement | Impact on Testing | Impact on Documentation |
|----------------------|-------------------|------------------------|
| **OWASP ASVS Level 2** | Must verify all V1–V14 sections; automated tests mapped to specific controls | Traceability matrix mapping tests to ASVS controls |
| **NIST SP 800-53** | Security Control Assessment (SCA) for SC-12 (Crypto Key Management), SC-13 (Crypto Protection) | System Security Plan (SSP) documenting each control |
| **GDPR Article 32** | Pen testing required; data breach simulation exercises | Data Protection Impact Assessment (DPIA); processing records |
| **ISO 27001 A.14.2** | Security testing at defined intervals; independent review | Testing procedures documented in ISMS; ISO audit evidence |
| **PCI DSS (if applicable)** | Quarterly vulnerability scans; annual pen test | Quarterly scan reports; pen test remediation evidence |
| **SOC 2 Type II** | Continuous monitoring evidence; change management testing | Control descriptions; evidence of periodic review |

**Documentation Deliverables Created by This SSDLC Process:**
1. Security Requirements Specification (this document — Q1)
2. Threat Model Report (this document — Q2)
3. Architecture Security Review (this document — Q3)
4. Test Results & Coverage Reports (from pytest + coverage)
5. Static Analysis Reports (from Bandit)
6. Dependency Vulnerability Reports (from pip audit)
7. Deployment Security Configuration (Dockerfile, nginx.conf)

---

## Question 7: Secure Deployment, Operations, and Incident Response

### 7a) Operational Security Risks in Cloud Environments

| Risk | Description | Affected Component | Severity |
|------|------------|-------------------|----------|
| **Key material exposure in memory** | Cloud VMs may swap RSA keys to disk; co-tenancy risks on shared hardware | Application runtime | High |
| **Container image vulnerabilities** | Base images may contain known CVEs | Docker deployment | High |
| **Object storage misconfiguration** | S3/blob storage set to public access | File storage | Critical |
| **Insufficient log protection** | Logs containing sensitive data exfiltrated or tampered | Audit system | High |
| **Secrets in environment variables** | Env vars visible in process listing, crash dumps | Configuration | Medium |
| **Orphaned encryption keys** | Keys persist after user deletion | Key storage | Medium |
| **Lack of key rotation** | Indefinitely-valid keys increase breach window | Key management | Medium |
| **Hypervisor-level attacks** | Side-channel attacks (Spectre/Meltdown) on shared infrastructure | Cloud infrastructure | Low–Medium |
| **Certificate expiry** | TLS certificate not renewed → service disruption or MITM | Nginx | Medium |

### 7b) Best Practices for Production

#### Secret Management

| Practice | Implementation |
|----------|---------------|
| No hardcoded secrets | All secrets via environment variables or secrets manager |
| Secrets manager | AWS Secrets Manager / HashiCorp Vault for production |
| Rotation support | JWT secret key rotatable; RSA keys support revocation |
| Encrypted at rest | Private keys encrypted with user-supplied passphrases |
| Audit access | All secret access logged and monitored |

#### Logging Best Practices

| Practice | Implementation in Prototype |
|----------|---------------------------|
| Structured logging | JSON format via `structlog` (machine-parseable) |
| Sensitive data redaction | `_scrub_sensitive()` processor removes passwords, tokens, keys |
| Unique request ID | `X-Request-ID` header traced through logs |
| Audit trail | `AuditLog` database table with user, action, IP, timestamp |
| Log integrity | Production: forward logs to immutable SIEM (CloudWatch, Splunk) |
| Log retention | 90-day retention for operational logs; 1-year for audit logs |
| No PII in debug logs | `DEBUG` mode only in development; `INFO`+ in production |

#### Monitoring

| Metric | Alert Condition | Response |
|--------|----------------|----------|
| Authentication failures | >10 per minute from single IP | Temporary IP block; investigation |
| 403 responses (authz failures) | >5 per minute from single user | Account review; potential IDOR attempt |
| Encryption operations | Unusual volume (>100/hour for single user) | Investigate potential abuse |
| Certificate expiry | <30 days to expiry | Auto-renew via Let's Encrypt / ACM |
| Container resource usage | CPU >80% sustained, Memory >90% | Scale horizontally; investigate |
| Error rate | >5% of requests returning 5xx | Incident response triggered |

### 7c) Incident Response Strategy for Cryptographic Key Compromise

#### Phase 1: Detection and Classification (0–30 minutes)

| Action | Responsibility | Detail |
|--------|---------------|--------|
| Alert triggered | SIEM / monitoring system | Anomalous key access pattern detected |
| Classify severity | On-call security engineer | Key type assessment: user key vs. JWT signing key vs. TLS key |
| Activate IRT | Incident Response Team lead | Declare incident; open war room |
| Contain impact scope | Security engineer | Identify which users/tenants are affected |

#### Phase 2: Containment (30 min – 2 hours)

**If User RSA Key Compromised:**
```
1. Revoke the compromised key:   POST /api/v1/keys/{key_id}/revoke
2. Invalidate all sessions for affected user:  Revoke all JTIs
3. Notify affected user(s)
4. Block the compromised key from any further operations
5. Capture forensic evidence (audit logs, access patterns)
```

**If JWT Signing Key Compromised:**
```
1. IMMEDIATELY rotate JWT_SECRET_KEY environment variable
2. Force-restart all application instances (invalidates all tokens)
3. All users must re-authenticate (token refresh fails with old key)
4. Review audit logs for unauthorized access during compromise window
5. Notify affected tenants
```

**If TLS Private Key Compromised:**
```
1. Revoke the certificate via Certificate Authority
2. Generate new key pair and certificate
3. Deploy new certificate to Nginx
4. Enable OCSP stapling for revocation
5. Review access logs for MITM evidence
```

#### Phase 3: Eradication (2–24 hours)

| Action | Detail |
|--------|--------|
| Root cause analysis | How was the key accessed? (vulnerability, insider, misconfigured access) |
| Patch vulnerability | Deploy fix to prevent recurrence |
| Re-encrypt affected data | If user RSA key: generate new key pair; re-encrypt all files |
| Credential rotation | Rotate all secrets (database passwords, API keys, signing keys) |
| Infrastructure review | Check for persistence mechanisms (backdoors, cron jobs) |

#### Phase 4: Recovery (24–72 hours)

| Action | Detail |
|--------|--------|
| Restore service | Verify clean state; gradually re-enable operations |
| User communication | Notify affected users with clear guidance |
| Compliance notification | Report to DPA within 72 hours if personal data affected (GDPR Art. 33) |
| Monitor closely | Enhanced monitoring for 30 days post-incident |

#### Phase 5: Post-Incident (1–2 weeks)

| Action | Detail |
|--------|--------|
| Post-mortem report | Documented timeline, root cause, impact, response effectiveness |
| Lessons learned | Update runbooks, detection rules, and training |
| Process improvements | Implement preventive controls (e.g., HSM for key storage) |
| SSDLC feedback | Update threat model and security requirements based on incident |

---

## Question 8: Maintenance, Evolution, and Cryptographic Agility

### 8a) SSDLC Support for Continuous Security Improvement

The SSDLC is not a one-time process — it establishes a feedback loop that continuously improves security post-deployment:

```
┌───────────────────────────────────────────────────────────────────┐
│                     CONTINUOUS SSDLC FEEDBACK LOOP                 │
│                                                                    │
│  ┌──────────────┐    ┌──────────────┐    ┌──────────────┐         │
│  │  PRODUCTION   │───▶│  ASSESSMENT  │───▶│  PLANNING    │         │
│  │  MONITORING   │    │  & REVIEW    │    │  & DESIGN    │         │
│  │              │    │              │    │              │         │
│  │  • Log analysis│   │  • Vuln scan │    │  • Update    │         │
│  │  • Metrics    │    │  • Pen test  │    │    threat    │         │
│  │  • Incidents  │    │  • Audit     │    │    model     │         │
│  │  • CVE alerts │    │  • Compliance│    │  • New reqs  │         │
│  └──────┬───────┘    └──────┬───────┘    └──────┬───────┘         │
│         │                   │                   │                  │
│         ▼                   ▼                   ▼                  │
│  ┌──────────────┐    ┌──────────────┐    ┌──────────────┐         │
│  │  RESPONSE     │◀──│  TESTING     │◀──│  IMPLEMENT   │         │
│  │              │    │              │    │              │         │
│  │  • Patch      │    │  • Regression│    │  • Fix vuln  │         │
│  │  • Deploy     │    │  • SAST/DAST│    │  • Update    │         │
│  │  • Monitor    │    │  • Pen test  │    │    deps      │         │
│  └──────────────┘    └──────────────┘    └──────────────┘         │
│                                                                    │
└───────────────────────────────────────────────────────────────────┘
```

| SSDLC Activity | Frequency | Purpose |
|----------------|-----------|---------|
| Dependency vulnerability scanning | Weekly (automated) | Detect newly disclosed CVEs in dependencies |
| Security regression testing | Every commit (CI/CD) | Ensure security fixes are not regressed |
| Penetration testing | Annually + after major changes | Discover complex attack chains |
| Threat model review | Semi-annually | Update for new features, changed threat landscape |
| Security requirements review | Quarterly | Align with evolving regulations (GDPR, NIS2) |
| Cryptographic standard review | Annually | Assess algorithm strength against NIST guidance |
| Incident post-mortem integration | Per incident | Feed lessons back into requirements and design |
| Security training | Annually | Keep development team current on attack techniques |

### 8b) Cryptographic Agility

**Definition:** Cryptographic agility is the ability of a system to switch cryptographic algorithms, key sizes, and protocols without requiring a fundamental redesign of the architecture.

#### Why Cryptographic Agility Matters

1. **Post-Quantum Threat:** NIST has standardised post-quantum algorithms (ML-KEM, ML-DSA). RSA and ECDSA will eventually be vulnerable to quantum computers running Shor's algorithm. Systems must be able to migrate to PQC algorithms.

2. **Algorithm Deprecation:** MD5 → SHA-1 → SHA-2 → SHA-3 shows a clear trend. RSA-2048 May be deprecated for key transport by NIST after 2030.

3. **Regulatory Changes:** GDPR, eIDAS, and national regulations may mandate specific algorithms. PCI DSS 4.0 requires TLS 1.2+ and deprecates certain cipher suites.

4. **Vulnerability Discovery:** If a practical attack against AES-GCM or RSA-OAEP is discovered, the system must be able to switch quickly.

#### How This Prototype Supports Cryptographic Agility

| Agility Aspect | Implementation |
|----------------|---------------|
| **Configurable key sizes** | `RSA_KEY_SIZE` environment variable (2048, 3072, 4096) — no code change needed |
| **Algorithm metadata stored per-key** | `KeyMetadata.algorithm` field records which algorithm was used |
| **Abstracted crypto service** | `RSAEncryptionService` class can be subclassed/swapped (e.g., `PostQuantumEncryptionService`) |
| **Versioned encrypted bundle format** | Header includes encrypted key length — different algorithms produce different key sizes, handled transparently |
| **Separated key management from encryption** | `KeyManager` and `RSAEncryptionService` are independent — new key types can be added without modifying file storage |
| **Configuration-driven** | Padding, hash algorithms, and key parameters are defined as class constants — easily modified |

#### Migration Path to Post-Quantum Cryptography

```
Phase 1 (Current):     RSA-4096 + AES-256-GCM
Phase 2 (Near-term):   Hybrid RSA-4096 + ML-KEM-768 + AES-256-GCM
Phase 3 (Long-term):   ML-KEM-1024 + AES-256-GCM (RSA deprecated)
```

The prototype's architecture supports this migration because:
- The `KeyManager` can store PQC keys alongside RSA keys
- The `RSAEncryptionService` can be extended to a `HybridEncryptionService`
- `KeyMetadata.algorithm` field allows routing to the correct decryption path based on key type
- Files encrypted with RSA remain decryptable — backward compatibility maintained

### 8c) Long-Term Risks of Hardcoded Cryptographic Choices

| Risk | Impact | Likelihood | Example |
|------|--------|-----------|---------|
| **Algorithm becomes broken** | All data encrypted with the broken algorithm is at risk; requires full re-encryption | Medium (10-year horizon) | SHA-1 collisions (2017), MD5 collisions (2004) |
| **Regulatory non-compliance** | Fines, loss of certifications, inability to operate in regulated sectors | Medium–High | PCI DSS deprecating TLS 1.0/1.1; NIST deprecating 3DES |
| **Quantum computing threat** | RSA-2048/4096 broken by sufficiently large quantum computers | Low (current), High (15-20 year horizon) | NIST PQC standardization (2024) signals urgency |
| **Key size deprecation** | 2048-bit RSA may be deprecated by NIST post-2030 | High (5-10 year horizon) | NIST SP 800-57 revision; CNSA 2.0 guidance |
| **Performance degradation** | Hardcoded parameters cannot be tuned for new hardware | Low | bcrypt cost factor tuning as hardware improves |
| **Vendor lock-in** | Hardcoded to a specific crypto library's API | Medium | Library abandonment or licensing changes |

#### Mitigation Strategies

1. **Never hardcode algorithms in business logic.** Use configuration or strategy patterns.
2. **Store algorithm identifiers with encrypted data.** The prototype stores `algorithm` in `KeyMetadata`, enabling algorithm-aware decryption.
3. **Design for backward compatibility.** Old ciphertext must remain decryptable even after algorithm upgrades.
4. **Test with multiple algorithm configurations.** Parameterised tests ensure the system works with different key sizes.
5. **Monitor NIST and IETF announcements.** Subscribe to NIST CSRC bulletins and crypto-related RFCs.
6. **Plan for harvest-now-decrypt-later attacks.** Assume adversaries are storing encrypted traffic for future quantum decryption. Encrypt sensitive data with post-quantum algorithms as soon as practical.

---

## Appendix: Project Structure

```
ssdlc-rsa-encryption-service/
├── .env.example                    # Environment config template
├── requirements.txt                # Pinned Python dependencies
├── pyproject.toml                  # Test + tool configuration
├── README.md                       # Project overview & run instructions
│
├── src/
│   ├── __init__.py
│   ├── main.py                     # FastAPI app entry point
│   ├── config.py                   # Secure config management
│   ├── database.py                 # Async SQLAlchemy engine
│   │
│   ├── auth/
│   │   ├── __init__.py
│   │   ├── models.py               # User, Tenant, FileRecord, AuditLog
│   │   ├── jwt_handler.py          # JWT create/decode/revoke
│   │   └── rbac.py                 # Role-based access control
│   │
│   ├── crypto/
│   │   ├── __init__.py
│   │   ├── key_manager.py          # RSA key generation & storage
│   │   └── rsa_service.py          # Hybrid RSA+AES encryption
│   │
│   ├── api/
│   │   ├── __init__.py
│   │   ├── middleware.py            # Security headers, JWT extraction
│   │   ├── routes_auth.py          # Auth endpoints
│   │   └── routes_files.py         # File & key endpoints
│   │
│   ├── storage/
│   │   ├── __init__.py
│   │   └── file_store.py           # Secure file persistence
│   │
│   └── utils/
│       ├── __init__.py
│       ├── logging_config.py       # Structured logging
│       └── validators.py           # Input validation
│
├── tests/
│   ├── __init__.py
│   ├── conftest.py                 # Test fixtures
│   ├── test_crypto.py              # Cryptographic tests
│   ├── test_auth.py                # Auth/RBAC tests
│   ├── test_api.py                 # API integration tests
│   └── test_security.py            # Security-specific tests
│
├── deployment/
│   ├── Dockerfile                  # Multi-stage secure build
│   ├── docker-compose.yml          # Service orchestration
│   └── nginx.conf                  # TLS termination config
│
└── docs/
    └── SSDLC_Report.md             # This document
```

---

*End of SSDLC Report*
