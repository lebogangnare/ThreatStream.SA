Create a project document at docs/SECURITY_STRATEGY.md for ThreatStream SA.

The document must establish our Progressive Security Maturity Strategy.

Our security philosophy:

ThreatStream SA will follow a security-first, lightweight development approach during its initial development. As the platform evolves, its security capabilities will progressively mature toward advanced security engineering and enterprise-inspired security practices.

Document these three maturity levels:

LEVEL 1 – SECURITY-FIRST FOUNDATION
- Secure HTTPS communication.
- Input validation.
- SHA-256 integrity verification.
- Secure configuration and secrets handling.
- Dependency minimisation.
- Secure file permissions.
- Unit and security-focused testing.
- Safe error handling and logging.
- SQLite security practices when database storage is introduced.

LEVEL 2 – ADVANCED SECURITY ENGINEERING
- Automated dependency vulnerability scanning.
- Static Application Security Testing (SAST).
- Software composition analysis.
- STRIDE threat modelling.
- Security testing in CI/CD.
- Stronger audit trails and integrity verification.

LEVEL 3 – ENTERPRISE-INSPIRED SECURITY
- Role-Based Access Control (RBAC), when multi-user functionality is introduced.
- Encryption at rest and secure key management.
- Centralised security logging.
- Advanced monitoring and alerting.
- Backup and recovery.
- Incident response procedures.
- Formal security policies.

Also document these principles:
- Security by design.
- Defence in depth.
- Least privilege.
- Separation of concerns.
- Data integrity.
- Confidentiality.
- Availability.
- Progressive security enhancement.
- Resource efficiency.

IMPORTANT:
- Do not implement any of these features in application code.
- Do not introduce new dependencies.
- Keep the document practical and appropriate for a lightweight Python CTI platform.
- Clearly distinguish currently implemented controls from future planned controls.
- Do not claim that planned controls are already implemented.
- Preserve the existing project structure.