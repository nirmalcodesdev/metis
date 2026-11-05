"""Account Takeover (ATO), OAuth/OIDC, Password Reset Poisoning & CORS Exploitation Tools."""

from metis.tools.ato.tools import (
    audit_cors_surface,
    audit_jwt_attacks,
    audit_mfa_flow,
    audit_oauth_sso_flow,
    audit_password_reset_flow,
    build_oauth_mutations,
    generate_cors_origin_probes,
)


__all__ = [
    "audit_cors_surface",
    "audit_jwt_attacks",
    "audit_mfa_flow",
    "audit_oauth_sso_flow",
    "audit_password_reset_flow",
    "build_oauth_mutations",
    "generate_cors_origin_probes",
]
