"""Fail-closed ScopeCompiler and hunter-lead seeder for AgntX-Hunter (NIPE)."""

from datetime import date
import hashlib
import ipaddress
import json
import re
from typing import Any, Iterable, Optional
from urllib.parse import urlsplit

from sqlalchemy.orm import Session

from app.models.cyber_asset import CyberAsset
from app.models.pentest import PentestEngagement
from app.models.scan_observation import ScanObservation
from app.models.scan_target import ScanTarget
from app.models.security_finding import SecurityFinding

ALLOWED_HTTP_METHODS = frozenset(
    {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}
)
WEB_PORTS = frozenset({80, 443, 3000, 5000, 8000, 8080, 8443, 8888, 9000})
WEB_SERVICES = frozenset({"http", "https", "http-alt", "https-alt", "http-proxy", "ssl/http"})
WEB_FAMILIES = [
    "injection",
    "client-side",
    "access-auth",
    "request-forgery",
    "file-path",
    "business-logic",
    "api",
]


class ScopeCompilationError(ValueError):
    """Raised when engagement scope fails fail-closed security validation."""


def _validate_host_or_cidr(target: str) -> str:
    value = (target or "").strip()
    if not value:
        raise ScopeCompilationError("Empty target host is not allowed")
    if "://" in value:
        parsed = urlsplit(value)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise ScopeCompilationError(f"Unsupported target URL: {value}")
        if parsed.username is not None or parsed.password is not None:
            raise ScopeCompilationError("Credentials in target URL are forbidden")
        value = parsed.hostname
    elif "/" in value:
        try:
            net = ipaddress.ip_network(value, strict=False)
            return str(net)
        except ValueError as exc:
            raise ScopeCompilationError(f"Invalid CIDR target: {value}") from exc

    if any(ch in value for ch in ("\\", "@", " ", "\t", "\n", "#")):
        raise ScopeCompilationError(f"Target contains forbidden characters: {value}")
    host = value.rstrip(".").lower()
    if not host:
        raise ScopeCompilationError("Target hostname cannot be empty")
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        ascii_host = host.encode("idna").decode("ascii")
        if len(ascii_host) > 253 or not all(
            re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
            for label in ascii_host.split(".")
        ):
            raise ScopeCompilationError(f"Invalid hostname in scope: {value}")
        return ascii_host


def validate_restricted_endpoint(rule: dict[str, Any]) -> dict[str, Any]:
    """Validate one restricted_endpoints v1 entry (matching AgntX scope.py)."""
    if not isinstance(rule, dict) or set(rule.keys()) != {"url", "methods"}:
        raise ScopeCompilationError(
            "restricted_endpoints entries must contain exactly 'url' and 'methods'"
        )
    url = rule["url"]
    if (
        not isinstance(url, str)
        or not url
        or any(ord(c) <= 32 or ord(c) == 127 for c in url)
        or "#" in url
        or "\\" in url
    ):
        raise ScopeCompilationError("restricted_endpoint url is malformed")

    parsed = urlsplit(url)
    if (
        parsed.scheme not in ("http", "https")
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
    ):
        raise ScopeCompilationError("restricted_endpoint must be HTTP(S) without credentials")

    _validate_host_or_cidr(parsed.hostname)
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    if not 1 <= port <= 65535:
        raise ScopeCompilationError("restricted_endpoint port out of range")

    path = parsed.path or "/"
    if path.startswith("//"):
        raise ScopeCompilationError("restricted_endpoint path cannot start with '//'")

    methods = rule["methods"]
    if (
        not isinstance(methods, list)
        or not methods
        or len(set(methods)) != len(methods)
        or any(m not in ALLOWED_HTTP_METHODS for m in methods)
    ):
        raise ScopeCompilationError("restricted_endpoint methods must be unique valid HTTP verbs")

    return {"url": url, "methods": list(methods)}


class ScopeCompiler:
    """Compiles a NexGuard PentestEngagement into an isolated AgntX scope.json."""

    def compile(
        self,
        db: Session,
        engagement: PentestEngagement,
        *,
        target_asset_ids: Optional[list[int]] = None,
        allowed_ports: Optional[list[int]] = None,
        restricted_endpoints: Optional[list[dict[str, Any]]] = None,
        allow_mutating_probes: bool = False,
        allow_external_recon_tools: bool = False,
        allow_infrastructure_scanning: bool = False,
        requests_per_second: float = 1.0,
        auth_headers: Optional[dict[str, str]] = None,
    ) -> tuple[dict[str, Any], str, str]:
        """Return ``(scope_document, agntx_engagement_id, scope_hash)``."""
        if not engagement.authorization_reference or not engagement.authorization_reference.strip():
            raise ScopeCompilationError(
                "authorization_reference is required before compiling NIPE scope"
            )
        if engagement.status in ("completed", "cancelled"):
            raise ScopeCompilationError(
                f"Cannot compile NIPE scope for {engagement.status} engagement"
            )
        if engagement.end_date and engagement.end_date < date.today():
            raise ScopeCompilationError("Engagement end_date has expired")
        if requests_per_second <= 0 or requests_per_second > 1.0:
            raise ScopeCompilationError("requests_per_second must be in (0, 1.0]")

        in_scope_hosts: set[str] = set()

        # Collect from tenant-scoped CyberAssets
        asset_query = db.query(CyberAsset).filter(
            CyberAsset.tenant_id == engagement.tenant_id,
            CyberAsset.is_active.is_(True),
        )
        if target_asset_ids:
            asset_query = asset_query.filter(CyberAsset.id.in_(target_asset_ids))
        for asset in asset_query.all():
            if asset.network_identifier:
                in_scope_hosts.add(_validate_host_or_cidr(asset.network_identifier))

        # Collect from tenant-scoped ScanTargets if no explicit asset IDs limited it
        if not target_asset_ids:
            targets = (
                db.query(ScanTarget)
                .filter(
                    ScanTarget.tenant_id == engagement.tenant_id,
                    ScanTarget.is_active.is_(True),
                )
                .all()
            )
            for tgt in targets:
                in_scope_hosts.add(_validate_host_or_cidr(tgt.target))

        # Fallback: parse explicit tokens from engagement.scope text if comma/newline-separated
        if not in_scope_hosts and engagement.scope:
            for token in re.split(r"[\s,;]+", engagement.scope.strip()):
                if token:
                    in_scope_hosts.add(_validate_host_or_cidr(token))

        if not in_scope_hosts:
            raise ScopeCompilationError(
                "No valid in-scope targets found for this tenant and engagement"
            )

        agntx_eid = f"ng-{engagement.tenant_id}-{engagement.id}"
        entry: dict[str, Any] = {
            "status": "authorized_limited",
            "authorization_reference": engagement.authorization_reference.strip(),
            "tenant_id": engagement.tenant_id,
            "in_scope": sorted(in_scope_hosts),
            "out_of_scope": [],
            "no_destructive": True,
            "no_dos": True,
            "approval_required": True,
            "allow_mutating_probes": bool(allow_mutating_probes),
            "allow_external_recon_tools": bool(allow_external_recon_tools),
            "allow_infrastructure_scanning": bool(allow_infrastructure_scanning),
            "requests_per_second": float(requests_per_second),
        }

        if allowed_ports:
            clean_ports = sorted({int(p) for p in allowed_ports if 1 <= int(p) <= 65535})
            if not clean_ports:
                raise ScopeCompilationError("allowed_ports produced no valid TCP/UDP ports")
            entry["allowed_ports"] = clean_ports

        if restricted_endpoints is not None:
            if not restricted_endpoints:
                raise ScopeCompilationError("restricted_endpoints cannot be an empty list")
            entry["restricted_endpoints"] = [
                validate_restricted_endpoint(rule) for rule in restricted_endpoints
            ]
            if auth_headers:
                entry["auth_context"] = {
                    "scoped_to_restricted_endpoints": True,
                    "headers": dict(auth_headers),
                }

        scope_doc = {"engagements": {agntx_eid: entry}}
        scope_hash = hashlib.sha256(
            json.dumps(entry, sort_keys=True, ensure_ascii=False).encode("utf-8")
        ).hexdigest()
        return scope_doc, agntx_eid, scope_hash


class HunterLeadSeeder:
    """Maps Nmap/CVE observations into deduplicated AgntX-Hunter hunter-lead candidates."""

    def build_leads(
        self,
        observations: Iterable[ScanObservation],
        findings_by_obs_id: Optional[dict[int, SecurityFinding]] = None,
        *,
        include_llm_family: bool = False,
    ) -> list[dict[str, Any]]:
        findings_by_obs_id = findings_by_obs_id or {}
        seen: set[tuple[str, str, str]] = set()
        leads: list[dict[str, Any]] = []

        for obs in observations:
            if obs.state != "open" or obs.port is None:
                continue

            service_name = (obs.service or "").lower()
            finding = findings_by_obs_id.get(obs.id)
            cve_hints = {
                "cpe": getattr(obs, "cpe", None) or (finding.cpe if finding else None),
                "cve_ids": (finding.cve_ids or []) if finding else [],
                "max_cvss_score": finding.max_cvss_score if finding else None,
                "is_kev": bool(finding.is_kev) if finding else False,
            }

            is_web = obs.port in WEB_PORTS or service_name in WEB_SERVICES
            if is_web:
                scheme = "https" if obs.port in (443, 8443) or "https" in service_name else "http"
                default_port = 443 if scheme == "https" else 80
                port_suffix = "" if obs.port == default_port else f":{obs.port}"
                url = f"{scheme}://{obs.host}{port_suffix}/"
                families = list(WEB_FAMILIES)
                if include_llm_family:
                    families.append("llm-security")
                for family in families:
                    key = (family, url, "GET")
                    if key in seen:
                        continue
                    seen.add(key)
                    leads.append(
                        {
                            "family": family,
                            "url": url,
                            "method": "GET",
                            "source": "nexguard_nmap",
                            "service": service_name or "http",
                            "hints": cve_hints,
                        }
                    )
            else:
                target_uri = f"{obs.host}:{obs.port}"
                for family in ("infra", "enterprise"):
                    key = (family, target_uri, obs.protocol or "tcp")
                    if key in seen:
                        continue
                    seen.add(key)
                    leads.append(
                        {
                            "family": family,
                            "target": obs.host,
                            "port": obs.port,
                            "protocol": obs.protocol or "tcp",
                            "service": service_name or "unknown",
                            "source": "nexguard_nmap",
                            "hints": cve_hints,
                        }
                    )

        return leads
