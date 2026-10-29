"""Caido proxy automation and active vulnerability testing tools."""

from metis.tools.proxy.auth_bypass import test_auth_bypass
from metis.tools.proxy.bypass_403 import test_403_bypass
from metis.tools.proxy.jwt_tools import test_jwt_vulnerabilities
from metis.tools.proxy.schema_oracle import adapt_400_request
from metis.tools.proxy.semantic_mutations import (
    test_http_parameter_pollution,
    test_json_schema_tampering,
    test_mass_assignment,
)


__all__ = [
    "adapt_400_request",
    "test_403_bypass",
    "test_auth_bypass",
    "test_http_parameter_pollution",
    "test_json_schema_tampering",
    "test_jwt_vulnerabilities",
    "test_mass_assignment",
]
