"""Local-first CVE, CVSS, EPSS, and CISA KEV enrichment service."""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import json
import logging
import re
from typing import Any, Callable, Optional
from urllib.error import URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

from sqlalchemy.orm import Session

from app.core.config import settings
from app.models.cve_cache import CveCache

logger = logging.getLogger(__name__)

HttpGetFn = Callable[[str, dict[str, str], int], dict[str, Any]]
KEV_CACHE_KEY = "__cisa_kev_catalog__"
CPE_23_PATTERN = re.compile(r"^cpe:2\.3:[aho]:[^:]+:[^:]+:[^:]+")


@dataclass(frozen=True)
class CveEnrichmentResult:
    lookup_key: Optional[str]
    cpe: Optional[str]
    cve_ids: list[str]
    max_cvss_score: Optional[float]
    cvss_vector: Optional[str]
    max_epss_score: Optional[float]
    is_kev: bool
    from_cache: bool = False


def _default_http_get(url: str, headers: dict[str, str], timeout: int) -> dict[str, Any]:
    req = Request(url, headers={"Accept": "application/json", **headers})
    with urlopen(req, timeout=timeout) as resp:  # nosec B310 - controlled config URLs
        return json.loads(resp.read().decode("utf-8"))


def normalize_cpe_and_key(
    *,
    cpe: Optional[str] = None,
    product: Optional[str] = None,
    version: Optional[str] = None,
) -> tuple[Optional[str], Optional[str]]:
    """Return ``(normalized_cpe, lookup_key)`` or ``(None, None)`` for versionless services."""
    if cpe:
        clean_cpe = cpe.strip().lower()
        if clean_cpe.startswith("cpe:/"):
            # Convert CPE 2.2 (cpe:/a:vendor:product:ver) -> CPE 2.3 prefix
            parts = clean_cpe[5:].split(":")
            while len(parts) < 4:
                parts.append("*")
            clean_cpe = f"cpe:2.3:{':'.join(parts[:4])}:*:*:*:*:*:*:*"
        if CPE_23_PATTERN.match(clean_cpe):
            return clean_cpe, clean_cpe

    if not version or not version.strip():
        return None, None
    if not product or not product.strip():
        return None, None

    norm_prod = re.sub(r"[^a-z0-9._-]+", "_", product.strip().lower()).strip("_")
    norm_ver = re.sub(r"[^a-z0-9._-]+", "_", version.strip().lower()).strip("_")
    if not norm_prod or not norm_ver:
        return None, None
    return None, f"banner:{norm_prod}:{norm_ver}"


class CveEnrichmentService:
    """Cache-first NVD + EPSS + CISA KEV enrichment with offline degradation."""

    def __init__(self, http_get: Optional[HttpGetFn] = None) -> None:
        self._http_get = http_get or _default_http_get

    def _is_fresh(self, entry: CveCache) -> bool:
        ttl = timedelta(hours=max(1, settings.CVE_CACHE_TTL_HOURS))
        fetched = entry.fetched_at
        if fetched.tzinfo is None:
            fetched = fetched.replace(tzinfo=timezone.utc)
        return datetime.now(timezone.utc) - fetched < ttl

    def _get_kev_set(self, db: Session) -> set[str]:
        cached = db.query(CveCache).filter(CveCache.lookup_key == KEV_CACHE_KEY).first()
        if cached and self._is_fresh(cached):
            return set(cached.cves_json or [])

        if settings.CVE_OFFLINE_MODE:
            return set(cached.cves_json or []) if cached else set()

        try:
            payload = self._http_get(
                settings.CISA_KEV_URL, {}, settings.CVE_HTTP_TIMEOUT_SECONDS
            )
            kev_ids = sorted(
                {
                    item["cveID"]
                    for item in payload.get("vulnerabilities", [])
                    if isinstance(item, dict) and item.get("cveID")
                }
            )
            if cached is None:
                cached = CveCache(
                    lookup_key=KEV_CACHE_KEY,
                    cves_json=kev_ids,
                    is_kev=True,
                )
                db.add(cached)
            else:
                cached.cves_json = kev_ids
                cached.fetched_at = datetime.now(timezone.utc)
            db.commit()
            return set(kev_ids)
        except Exception as exc:
            logger.warning("Failed to refresh CISA KEV catalog: %s", exc)
            return set(cached.cves_json or []) if cached else set()

    def _fetch_nvd(
        self, normalized_cpe: Optional[str], product: Optional[str], version: Optional[str]
    ) -> tuple[list[str], Optional[float], Optional[str]]:
        params: dict[str, str] = {"resultsPerPage": "20"}
        if normalized_cpe:
            params["cpeName"] = normalized_cpe
        else:
            params["keywordSearch"] = f"{product} {version}".strip()

        headers: dict[str, str] = {}
        if settings.NVD_API_KEY:
            headers["apiKey"] = settings.NVD_API_KEY

        url = f"{settings.NVD_API_URL}?{urlencode(params)}"
        data = self._http_get(url, headers, settings.CVE_HTTP_TIMEOUT_SECONDS)

        cve_ids: list[str] = []
        max_cvss: Optional[float] = None
        best_vector: Optional[str] = None

        for vuln in data.get("vulnerabilities", []):
            cve_obj = vuln.get("cve", {}) if isinstance(vuln, dict) else {}
            cve_id = cve_obj.get("id")
            if not cve_id:
                continue
            cve_ids.append(cve_id)

            metrics = cve_obj.get("metrics", {})
            for metric_key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                metric_list = metrics.get(metric_key) or []
                for item in metric_list:
                    cvss_data = item.get("cvssData", {})
                    score = cvss_data.get("baseScore")
                    if isinstance(score, (int, float)):
                        if max_cvss is None or float(score) > max_cvss:
                            max_cvss = float(score)
                            best_vector = cvss_data.get("vectorString")
        return sorted(set(cve_ids)), max_cvss, best_vector

    def _fetch_max_epss(self, cve_ids: list[str]) -> Optional[float]:
        if not cve_ids:
            return None
        url = f"{settings.EPSS_API_URL}?{urlencode({'cve': ','.join(cve_ids[:30])})}"
        data = self._http_get(url, {}, settings.CVE_HTTP_TIMEOUT_SECONDS)
        scores = []
        for item in data.get("data", []):
            try:
                scores.append(float(item["epss"]))
            except (KeyError, TypeError, ValueError):
                continue
        return max(scores) if scores else None

    def enrich(
        self,
        db: Session,
        *,
        cpe: Optional[str] = None,
        product: Optional[str] = None,
        version: Optional[str] = None,
    ) -> CveEnrichmentResult:
        """Enrich a service observation using cache-first CVE/EPSS/KEV lookups."""
        normalized_cpe, lookup_key = normalize_cpe_and_key(
            cpe=cpe, product=product, version=version
        )
        if lookup_key is None:
            return CveEnrichmentResult(
                lookup_key=None,
                cpe=None,
                cve_ids=[],
                max_cvss_score=None,
                cvss_vector=None,
                max_epss_score=None,
                is_kev=False,
            )

        cached = db.query(CveCache).filter(CveCache.lookup_key == lookup_key).first()
        if cached and self._is_fresh(cached):
            return CveEnrichmentResult(
                lookup_key=lookup_key,
                cpe=normalized_cpe,
                cve_ids=list(cached.cves_json or []),
                max_cvss_score=cached.max_cvss_score,
                cvss_vector=cached.cvss_vector,
                max_epss_score=cached.max_epss_score,
                is_kev=bool(cached.is_kev),
                from_cache=True,
            )

        if settings.CVE_OFFLINE_MODE:
            if cached:
                return CveEnrichmentResult(
                    lookup_key=lookup_key,
                    cpe=normalized_cpe,
                    cve_ids=list(cached.cves_json or []),
                    max_cvss_score=cached.max_cvss_score,
                    cvss_vector=cached.cvss_vector,
                    max_epss_score=cached.max_epss_score,
                    is_kev=bool(cached.is_kev),
                    from_cache=True,
                )
            return CveEnrichmentResult(
                lookup_key=lookup_key,
                cpe=normalized_cpe,
                cve_ids=[],
                max_cvss_score=None,
                cvss_vector=None,
                max_epss_score=None,
                is_kev=False,
            )

        try:
            cve_ids, max_cvss, cvss_vector = self._fetch_nvd(
                normalized_cpe, product, version
            )
            max_epss = self._fetch_max_epss(cve_ids) if cve_ids else None
            kev_set = self._get_kev_set(db) if cve_ids else set()
            is_kev = any(cid in kev_set for cid in cve_ids)

            if cached is None:
                cached = CveCache(
                    lookup_key=lookup_key,
                    cves_json=cve_ids,
                    max_cvss_score=max_cvss,
                    cvss_vector=cvss_vector,
                    max_epss_score=max_epss,
                    is_kev=is_kev,
                )
                db.add(cached)
            else:
                cached.cves_json = cve_ids
                cached.max_cvss_score = max_cvss
                cached.cvss_vector = cvss_vector
                cached.max_epss_score = max_epss
                cached.is_kev = is_kev
                cached.fetched_at = datetime.now(timezone.utc)
            db.commit()

            return CveEnrichmentResult(
                lookup_key=lookup_key,
                cpe=normalized_cpe,
                cve_ids=cve_ids,
                max_cvss_score=max_cvss,
                cvss_vector=cvss_vector,
                max_epss_score=max_epss,
                is_kev=is_kev,
                from_cache=False,
            )
        except (URLError, TimeoutError, ValueError, json.JSONDecodeError) as exc:
            logger.warning("CVE enrichment lookup failed for %s: %s", lookup_key, exc)
            if cached:
                return CveEnrichmentResult(
                    lookup_key=lookup_key,
                    cpe=normalized_cpe,
                    cve_ids=list(cached.cves_json or []),
                    max_cvss_score=cached.max_cvss_score,
                    cvss_vector=cached.cvss_vector,
                    max_epss_score=cached.max_epss_score,
                    is_kev=bool(cached.is_kev),
                    from_cache=True,
                )
            return CveEnrichmentResult(
                lookup_key=lookup_key,
                cpe=normalized_cpe,
                cve_ids=[],
                max_cvss_score=None,
                cvss_vector=None,
                max_epss_score=None,
                is_kev=False,
            )
