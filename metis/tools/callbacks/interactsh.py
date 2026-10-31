"""Interactsh Out-of-Band (OAST) protocol client for Metis.

Implements the ProjectDiscovery Interactsh client-server protocol using standard
library HTTP and the project's existing ``cryptography`` dependency.
Generates RSA-2048 keypairs, registers sessions, polls for out-of-band interactions
(HTTP, DNS, SMTP), and decrypts payload records via RSA-OAEP (SHA-256) and AES (CTR/CFB).
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import secrets
import string
import warnings
from datetime import UTC, datetime
from typing import Any
from urllib.parse import parse_qs, urlsplit

import requests
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


logger = logging.getLogger(__name__)

# Default public interactsh servers
DEFAULT_INTERACTSH_SERVERS = (
    "oast.fun,oast.live,oast.pro,oast.site,oast.online,oast.me"
)
CORRELATION_ID_LENGTH = 20
NONCE_LENGTH = 13


def _generate_alnum_token(length: int) -> str:
    """Generate a lowercase alphanumeric random token."""
    chars = string.ascii_lowercase + string.digits
    return "".join(secrets.choice(chars) for _ in range(length))


class InteractshClient:
    """Clean stdlib + cryptography client for the ProjectDiscovery Interactsh protocol."""

    def __init__(
        self,
        server: str | None = None,
        domain: str | None = None,
        token: str | None = None,
    ) -> None:
        self.server_config = server or DEFAULT_INTERACTSH_SERVERS
        self.domain_config = domain
        self.token = token

        self.active_server: str | None = None
        self.active_domain: str | None = None
        self.correlation_id: str = _generate_alnum_token(CORRELATION_ID_LENGTH)
        self.secret_key: str = _generate_alnum_token(16)
        self.registered: bool = False

        self._private_key: rsa.RSAPrivateKey | None = None
        self._seen_hit_hashes: set[str] = set()
        self._registered_routes: dict[str, dict[str, Any]] = {}

    def _ensure_keypair(self) -> None:
        if self._private_key is None:
            self._private_key = rsa.generate_private_key(
                public_exponent=65537,
                key_size=2048,
            )

    def _get_public_key_b64_pem(self) -> str:
        self._ensure_keypair()
        assert self._private_key is not None
        pub = self._private_key.public_key()
        pem = pub.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        return base64.b64encode(pem).decode("ascii")

    def _export_private_key_pem(self) -> str:
        self._ensure_keypair()
        assert self._private_key is not None
        pem = self._private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        return pem.decode("ascii")

    def _import_private_key_pem(self, pem_str: str) -> None:
        try:
            self._private_key = serialization.load_pem_private_key(
                pem_str.encode("ascii"),
                password=None,
            )  # type: ignore[assignment]
        except Exception:
            logger.exception("Failed to import Interactsh private key from PEM")
            self._private_key = None

    def register(self) -> bool:
        """Register the client session with the configured Interactsh server."""
        if self.registered and self.active_server:
            return True

        self._ensure_keypair()
        b64_pubkey = self._get_public_key_b64_pem()

        candidates = [s.strip() for s in self.server_config.split(",") if s.strip()]
        headers: dict[str, str] = {"Content-Type": "application/json"}
        if self.token:
            headers["Authorization"] = self.token

        payload = {
            "public-key": b64_pubkey,
            "secret-key": self.secret_key,
            "correlation-id": self.correlation_id,
        }

        for srv in candidates:
            server_url = srv if "://" in srv else f"https://{srv}"
            reg_url = f"{server_url.rstrip('/')}/register"
            try:
                resp = requests.post(
                    reg_url,
                    json=payload,
                    headers=headers,
                    timeout=5.0,
                )
                if resp.status_code == 200:
                    parsed_srv = urlsplit(server_url)
                    host = parsed_srv.hostname or srv
                    self.active_server = server_url
                    self.active_domain = self.domain_config or host
                    self.registered = True
                    logger.info(
                        "Interactsh registered successfully with %s (domain=%s)",
                        server_url,
                        self.active_domain,
                    )
                    return True
                logger.debug(
                    "Interactsh registration at %s failed: status=%d, body=%s",
                    reg_url,
                    resp.status_code,
                    resp.text[:100],
                )
            except Exception as exc:  # noqa: BLE001
                logger.debug("Interactsh candidate %s unreachable: %s", reg_url, exc)

        logger.error("Failed to register with any Interactsh server candidate")
        return False

    def generate_endpoint(
        self,
        path: str = "/oob",
        correlation_token: str | None = None,
        response_body: str = "OK",
        status_code: int = 200,
        content_type: str = "text/plain",
        redirect_location: str | None = None,
    ) -> dict[str, Any]:
        """Generate an out-of-band interaction endpoint for this session."""
        if not self.registered:
            ok = self.register()
            if not ok:
                raise RuntimeError("Failed to register with Interactsh collaborator")

        domain = self.active_domain or "oast.fun"
        nonce = _generate_alnum_token(NONCE_LENGTH)
        subdomain = f"{self.correlation_id}{nonce}.{domain}"

        norm_path = "/" + (path or "oob").strip().lstrip("/")
        corr_token = correlation_token or f"oob-{secrets.token_hex(6)}"

        endpoint_url = f"https://{subdomain}{norm_path}"
        tokenized_url = f"https://{corr_token}.{subdomain}{norm_path}"

        route_cfg = {
            "path": norm_path,
            "response_body": response_body or "OK",
            "status_code": int(status_code),
            "content_type": content_type or "text/plain",
            "redirect_location": (redirect_location or "").strip() or None,
            "correlation_token": corr_token,
            "subdomain": subdomain,
            "transport": "interactsh",
        }
        self._registered_routes[norm_path] = route_cfg

        return {
            "success": True,
            "transport": "interactsh",
            "domain": subdomain,
            "endpoint_url": endpoint_url,
            "tokenized_callback_url": tokenized_url,
            "correlation_token": corr_token,
            "route": route_cfg,
        }

    def poll(self, timeout: float = 3.0) -> list[dict[str, Any]]:
        """Poll the active Interactsh server for new interaction records."""
        if not self.registered or not self.active_server or self._private_key is None:
            return []

        poll_url = (
            f"{self.active_server.rstrip('/')}/poll"
            f"?id={self.correlation_id}&secret={self.secret_key}"
        )
        headers: dict[str, str] = {}
        if self.token:
            headers["Authorization"] = self.token

        try:
            resp = requests.get(poll_url, headers=headers, timeout=timeout)
            if resp.status_code != 200:
                logger.debug("Interactsh poll status: %d", resp.status_code)
                return []
            body = resp.json()
        except Exception as exc:  # noqa: BLE001
            logger.debug("Interactsh poll failed: %s", exc)
            return []

        enc_aes_key_b64 = body.get("aes_key")
        raw_items = (body.get("data") or []) + (body.get("extra") or [])
        if not enc_aes_key_b64 or not raw_items:
            return []

        try:
            enc_aes_key = base64.b64decode(enc_aes_key_b64)
            aes_key = self._private_key.decrypt(
                enc_aes_key,
                padding.OAEP(
                    mgf=padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None,
                ),
            )
        except Exception:
            logger.exception("Failed to decrypt Interactsh AES key")
            return []

        new_hits: list[dict[str, Any]] = []
        for raw_b64 in raw_items:
            hit = self._decrypt_item(raw_b64, aes_key)
            if hit:
                content_str = (
                    f"{hit.get('protocol')}:{hit.get('full_id')}:"
                    f"{hit.get('timestamp')}:{hit.get('client_ip')}:{hit.get('body')}"
                )
                content_bytes = content_str.encode("utf-8", errors="replace")
                hit_hash = hashlib.sha256(content_bytes).hexdigest()
                if hit_hash not in self._seen_hit_hashes:
                    self._seen_hit_hashes.add(hit_hash)
                    new_hits.append(hit)

        return new_hits

    def _decrypt_item(self, raw_b64: str, aes_key: bytes) -> dict[str, Any] | None:
        try:
            raw_bytes = base64.b64decode(raw_b64)
            if len(raw_bytes) < 17:
                return None
            iv, ct = raw_bytes[:16], raw_bytes[16:]
            decrypted_bytes: bytes | None = None

            # 1. Attempt CTR mode decryption (modern interactsh default)
            try:
                cipher_ctr = Cipher(algorithms.AES(aes_key), modes.CTR(iv))
                dec_ctr = cipher_ctr.decryptor()
                decrypted_bytes = dec_ctr.update(ct) + dec_ctr.finalize()
                parsed = json.loads(decrypted_bytes.decode("utf-8"))
            except (ValueError, KeyError, json.JSONDecodeError, UnicodeDecodeError):
                # 2. Fall back to CFB mode decryption (legacy servers)
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore")
                    cipher_cfb = Cipher(algorithms.AES(aes_key), modes.CFB(iv))
                    dec_cfb = cipher_cfb.decryptor()
                    decrypted_bytes = dec_cfb.update(ct) + dec_cfb.finalize()
                parsed = json.loads(decrypted_bytes.decode("utf-8"))

            return self._parse_interaction(parsed)
        except Exception:  # noqa: BLE001
            logger.debug("Failed to decrypt or parse an interaction item", exc_info=True)
            return None

    def _parse_interaction(self, raw: dict[str, Any]) -> dict[str, Any] | None:
        protocol = str(raw.get("protocol") or "http").lower()
        full_id = str(raw.get("full-id") or "")
        remote_addr = str(raw.get("remote-address") or "unknown")
        raw_req = str(raw.get("raw-request") or "")
        ts = str(
            raw.get("timestamp") or datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
        )

        if protocol == "http":
            head_part, _, body_part = raw_req.partition("\r\n\r\n")
            lines = head_part.split("\r\n")
            req_line = lines[0] if lines else "GET / HTTP/1.1"
            parts = req_line.split(" ")
            method = parts[0] if parts else "GET"
            raw_target = parts[1] if len(parts) >= 2 else "/"
            split_target = urlsplit(raw_target)
            path = split_target.path or "/"
            query = split_target.query or ""
            headers: dict[str, str] = {}
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip()] = v.strip()
            body_content = body_part[:4096]
        else:
            method = protocol.upper()
            q_type = raw.get("q-type")
            path = f"/{q_type}" if q_type else "/"
            query = full_id
            headers = {"protocol": protocol}
            if q_type:
                headers["q-type"] = str(q_type)
            body_content = raw_req[:4096]

        return {
            "id": f"hit-oast-{secrets.token_hex(4)}",
            "protocol": protocol,
            "transport": "interactsh",
            "method": method,
            "path": path,
            "query": query,
            "query_params": dict(parse_qs(query, keep_blank_values=True)),
            "headers": headers,
            "body": body_content,
            "client_ip": remote_addr,
            "full_id": full_id,
            "timestamp": ts,
        }

    def close(self) -> None:
        """Deregister and clean up the Interactsh session."""
        if not self.registered or not self.active_server:
            return

        dereg_url = f"{self.active_server.rstrip('/')}/deregister"
        headers: dict[str, str] = {"Content-Type": "application/json"}
        if self.token:
            headers["Authorization"] = self.token

        try:
            requests.post(
                dereg_url,
                json={
                    "correlation-id": self.correlation_id,
                    "secret-key": self.secret_key,
                },
                headers=headers,
                timeout=3.0,
            )
        except Exception as exc:  # noqa: BLE001
            logger.debug("Interactsh deregister exception: %s", exc)
        finally:
            self.registered = False

    def export_state(self) -> dict[str, Any]:
        """Export client state for disk persistence."""
        return {
            "server_config": self.server_config,
            "domain_config": self.domain_config,
            "active_server": self.active_server,
            "active_domain": self.active_domain,
            "token": self.token,
            "correlation_id": self.correlation_id,
            "secret_key": self.secret_key,
            "registered": self.registered,
            "private_key_pem": (
                self._export_private_key_pem() if self._private_key is not None else None
            ),
            "seen_hit_hashes": list(self._seen_hit_hashes),
            "registered_routes": self._registered_routes,
        }

    def hydrate_state(self, state: dict[str, Any]) -> None:
        """Restore client state from disk persistence."""
        self.server_config = str(state.get("server_config") or self.server_config)
        self.domain_config = state.get("domain_config") or self.domain_config
        self.active_server = state.get("active_server") or self.active_server
        self.active_domain = state.get("active_domain") or self.active_domain
        self.token = state.get("token") or self.token
        self.correlation_id = str(state.get("correlation_id") or self.correlation_id)
        self.secret_key = str(state.get("secret_key") or self.secret_key)
        self.registered = bool(state.get("registered", False))
        if state.get("private_key_pem"):
            self._import_private_key_pem(str(state["private_key_pem"]))
        if isinstance(state.get("seen_hit_hashes"), list):
            self._seen_hit_hashes.update(state["seen_hit_hashes"])
        if isinstance(state.get("registered_routes"), dict):
            self._registered_routes.update(state["registered_routes"])
