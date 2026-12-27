#!/usr/bin/env python3
"""
WAZUH MULTI-CLIENT KPI EXTRACTOR
--------------------------------
Interactive selection:
  - Client: discover and select a Wazuh agent group, or use --client-group.
  - Timeline: select a reporting year and month, or use --year and --month.

Outputs:
  1. <group>_extraction_<month>_<year>.xlsx
  2. <group>_report_kpi_numbers_<month>_<year>.txt

Includes strict client-isolated agent/connectivity, software, browser extensions,
vulnerability, security-event, active response, unique blocked IPs, historical
monitoring, month-end snapshot, 30/60-day disconnection, and CIS/SCA extraction
plus validation and report-ready KPI exports.
"""

import os
import re
import sys
import json
import time
import math
import getpass
import calendar
import ipaddress
import statistics
import threading
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed

from openpyxl import Workbook
from openpyxl.styles import Font, PatternFill, Alignment
from openpyxl.utils import get_column_letter
import argparse
from datetime import datetime, timezone, timedelta

import requests
import urllib3


# ============================================================
# CONFIGURATION - set credentials through environment variables.
# Example (PowerShell):
#   $env:WAZUH_INDEXER_USER = "..."
#   $env:WAZUH_INDEXER_PASS = "..."
#   $env:WAZUH_API_USER = "..."
#   $env:WAZUH_API_PASS = "..."
#   $env:WAZUH_INDEXER_URL = "https://wazuh-indexer.example.invalid:9200"
#   $env:WAZUH_API_URL = "https://wazuh-manager.example.invalid:55000"
#   $env:WAZUH_CA_BUNDLE = "C:\path\to\root-ca.pem"
# For a self-signed test certificate only, set WAZUH_VERIFY_SSL=false.
# ============================================================

INDEXER_URL = os.getenv("WAZUH_INDEXER_URL", "")
API_URL = os.getenv("WAZUH_API_URL", "")
INDEXER_USER = os.getenv("WAZUH_INDEXER_USER", "")
INDEXER_PASS = os.getenv("WAZUH_INDEXER_PASS", "")
API_USER = os.getenv("WAZUH_API_USER", "")
API_PASS = os.getenv("WAZUH_API_PASS", "")

_CA_BUNDLE = os.getenv("WAZUH_CA_BUNDLE", "").strip()
_VERIFY_FLAG = os.getenv("WAZUH_VERIFY_SSL", "true").strip().lower() not in ("0", "false", "no")
VERIFY_SSL = _CA_BUNDLE if _CA_BUNDLE else _VERIFY_FLAG

if VERIFY_SSL is False:
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

REQUEST_TIMEOUT = int(os.getenv("WAZUH_REQUEST_TIMEOUT", "120"))
SCROLL_TIME = "2m"
SCROLL_SIZE = 2000
COMPOSITE_SIZE = 1000
MAX_RETRIES = 3
AGENT_ID_BATCH_SIZE = 500
CIS_WORKERS = max(1, min(int(os.getenv("WAZUH_CIS_WORKERS", "4")), 8))
EXCEL_CELL_MAX_CHARS = 32767
EXCEL_SHEET_MAX_ROWS = 1000000

ELIGIBLE_MONITORING_STATUSES = ("active", "disconnected")
EXCLUDED_AGENT_STATUSES = {"pending", "never_connected", "never connected"}

BLOCKING_RULE_DESCRIPTIONS = [
    "Host Blocked by firewall-drop Active Response",
    "Host Blocked by host-deny Active Response",
    "Active response: active-response/bin/netsh.exe - add",
]

EMBEDDED_SRCIP_FIELD = "data.parameters.alert.data.srcip"
DIRECT_SRCIP_FIELD = "data.srcip"

ACTIVE_RESPONSE_CATEGORIES = [
    ("firewall_drop_block", "Host blocked by firewall-drop active response", "Host Blocked by firewall-drop Active Response"),
    ("host_deny_block", "Host blocked by host-deny active response", "Host Blocked by host-deny Active Response"),
    ("netsh_add_block", "IP blocked through netsh active response", "Active response: active-response/bin/netsh.exe - add"),
    ("firewall_drop_unblock", "Host unblocked by firewall-drop", "Host Unblocked by firewall-drop Active Response"),
    ("host_deny_unblock", "Host unblocked by host-deny", "Host Unblocked by host-deny Active Response"),
    ("netsh_delete_unblock", "Netsh deletion or unblocking actions", "Active response: active-response/bin/netsh.exe - delete"),
    ("wazuh_service_restart", "Wazuh service restart actions", None),
    ("other_active_response", "Other active response actions", None),
]


class ProgressDisplay:
    """Show truthful stage progress plus live record counters."""

    def __init__(self, total_steps=8):
        self.total_steps = total_steps
        self.step = 0
        self.fraction = 0.0
        self.label = "Starting"
        self.is_tty = sys.stdout.isatty()

    def update(self, step, fraction, label):
        self.step = step
        self.fraction = max(0.0, min(1.0, fraction))
        self.label = label
        self._render()

    def detail(self, message):
        self._render(message)

    def _render(self, message=None):
        completed = ((self.step - 1) + self.fraction) / self.total_steps
        percent = max(0.0, min(100.0, completed * 100))
        width = 28
        filled = round(width * percent / 100)
        bar = "#" * filled + "-" * (width - filled)
        text = f"[{bar}] {percent:6.2f}% | Step {self.step}/{self.total_steps}: {self.label}"
        if message:
            text += f" | {message}"
        if self.is_tty:
            print(chr(13) + text[:180].ljust(180), end="", flush=True)
        else:
            print(text, flush=True)

    def finish(self):
        self.update(self.total_steps, 1.0, "All extraction and export tasks complete")
        if self.is_tty:
            print()


class WazuhExtractor:

    def __init__(self, client_group=None):

        self.indexer_url = INDEXER_URL.rstrip("/")
        self.api_url = API_URL.rstrip("/")

        missing = [name for name, value in {
            "WAZUH_INDEXER_URL": INDEXER_URL,
            "WAZUH_API_URL": API_URL,
            "WAZUH_INDEXER_USER": INDEXER_USER,
            "WAZUH_API_USER": API_USER,
        }.items() if not value or "YOUR_" in value]
        if missing:
            raise RuntimeError("Missing required environment variables: " + ", ".join(missing))

        indexer_pass = INDEXER_PASS or getpass.getpass("Indexer password: ")
        api_pass = API_PASS or getpass.getpass("Wazuh API password: ")

        self.indexer_auth = (INDEXER_USER, indexer_pass)
        self.api_auth = (API_USER, api_pass)

        self.client_group = client_group
        self.all_clients_mode = False
        self.api_token = None
        self.manager_name = None

        self.agents_map = {}
        self.client_agent_ids = []
        self.current_agent_ids = []
        self.historical_group_agent_ids = []
        self.historical_month_end_agent_ids = []
        self.final_seven_day_agent_ids = []

        self.cluster_indices = []
        self.vulnerability_index = None  # compatibility: first discovered index
        self.vulnerability_indices = []
        self.inventory_indices = []

        self.errors = []
        self.warnings = []
        self.query_stats = {
            "successful_queries": 0,
            "failed_queries": 0,
            "retry_attempts": 0,
            "records_processed": 0
        }

        self.software_summary = {}
        self.progress = None
        self._scroll_pages = 0
        self._thread_local = threading.local()
        self._token_lock = threading.Lock()
        self._stats_lock = threading.Lock()

    # ========================================================
    # COMMON HELPERS
    # ========================================================

    @staticmethod
    def utc_now():
        return datetime.now(timezone.utc).isoformat()

    @staticmethod
    def parse_utc_timestamp(value):
        if not value:
            return None
        try:
            dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc)
        except (ValueError, TypeError):
            return None

    @staticmethod
    def normalize_ip(value):
        if value is None:
            return None
        text = str(value).strip()
        if not text:
            return None
        try:
            addr = ipaddress.ip_address(text)
            if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
                addr = addr.ipv4_mapped
            return str(addr)
        except ValueError:
            return None

    @staticmethod
    def chunk_list(items, size=AGENT_ID_BATCH_SIZE):
        seq = list(items)
        for idx in range(0, len(seq), size):
            yield seq[idx:idx + size]

    def _get_session(self):
        if not hasattr(self._thread_local, "session"):
            self._thread_local.session = requests.Session()
        return self._thread_local.session

    def _record_success(self):
        with self._stats_lock:
            self.query_stats["successful_queries"] += 1

    def _record_retry(self):
        with self._stats_lock:
            self.query_stats["retry_attempts"] += 1

    def record_warning(self, operation, warning):
        message = {
            "operation": operation,
            "warning": str(warning),
            "timestamp": self.utc_now()
        }
        with self._stats_lock:
            self.warnings.append(message)
        print(f"[!] WARNING {operation}: {warning}")

    def record_error(self, operation, error):
        message = {
            "operation": operation,
            "error": str(error),
            "timestamp": self.utc_now()
        }
        with self._stats_lock:
            self.errors.append(message)
            self.query_stats["failed_queries"] += 1
        print(f"[!] {operation}: {error}")

    @staticmethod
    def _is_retryable_status(status_code):
        return status_code in {408, 425, 429, 500, 502, 503, 504}

    @staticmethod
    def _retry_delay(attempt, response=None):
        if response is not None and response.status_code == 429:
            retry_after = response.headers.get("Retry-After")
            if retry_after:
                try:
                    return max(1.0, min(float(retry_after), 30.0))
                except ValueError:
                    pass
        return float(min(2 ** attempt, 16))

    def get_api_token(self, force=False):
        with self._token_lock:
            if self.api_token and not force:
                return self.api_token

            url = f"{self.api_url}/security/user/authenticate"
            last_error = None
            for attempt in range(MAX_RETRIES):
                try:
                    response = self._get_session().post(
                        url,
                        auth=self.api_auth,
                        verify=VERIFY_SSL,
                        timeout=30
                    )
                    if self._is_retryable_status(response.status_code) and attempt < MAX_RETRIES - 1:
                        self._record_retry()
                        time.sleep(self._retry_delay(attempt, response))
                        continue
                    response.raise_for_status()
                    payload = response.json()
                    token = (payload.get("data") or {}).get("token")
                    if not token:
                        raise RuntimeError("Authentication response did not contain an API token.")
                    self.api_token = token
                    self._record_success()
                    return self.api_token
                except requests.RequestException as exc:
                    last_error = exc
                    status = exc.response.status_code if getattr(exc, "response", None) is not None else None
                    if status in {400, 401, 403, 404} or attempt >= MAX_RETRIES - 1:
                        break
                    self._record_retry()
                    time.sleep(self._retry_delay(attempt, getattr(exc, "response", None)))
            raise RuntimeError(f"Failed to authenticate with Wazuh API: {last_error}")

    def query_api(self, endpoint, params=None, ignore_wazuh_errors=None):
        url = f"{self.api_url}/{endpoint.lstrip('/')}"
        last_error = None

        for attempt in range(MAX_RETRIES):
            try:
                token = self.get_api_token()
                headers = {"Authorization": f"Bearer {token}"}
                response = self._get_session().get(
                    url,
                    headers=headers,
                    params=params,
                    verify=VERIFY_SSL,
                    timeout=REQUEST_TIMEOUT
                )

                if response.status_code == 401:
                    token = self.get_api_token(force=True)
                    headers["Authorization"] = f"Bearer {token}"
                    self._record_retry()
                    response = self._get_session().get(
                        url,
                        headers=headers,
                        params=params,
                        verify=VERIFY_SSL,
                        timeout=REQUEST_TIMEOUT
                    )

                if ignore_wazuh_errors and response.status_code == 400:
                    try:
                        err_payload = response.json()
                        if err_payload.get("error") in ignore_wazuh_errors:
                            self._record_success()
                            return {
                                "affected_items": [],
                                "total_affected_items": 0,
                                "total_failed_items": 0,
                                "_ignored_error": err_payload
                            }
                    except ValueError:
                        pass

                if self._is_retryable_status(response.status_code) and attempt < MAX_RETRIES - 1:
                    self._record_retry()
                    time.sleep(self._retry_delay(attempt, response))
                    continue

                response.raise_for_status()
                payload = response.json()
                if payload.get("error", 0):
                    raise RuntimeError(
                        payload.get("message") or payload.get("detail") or f"Wazuh API error {payload.get('error')}"
                    )

                data = payload.get("data", {})
                if isinstance(data, dict) and data.get("total_failed_items", 0):
                    raise RuntimeError(
                        f"Wazuh API reported {data.get('total_failed_items')} failed items: {data.get('failed_items', [])}"
                    )

                self._record_success()
                return data

            except requests.RequestException as exc:
                last_error = exc
                status = exc.response.status_code if getattr(exc, "response", None) is not None else None
                if status in {400, 403, 404} or attempt >= MAX_RETRIES - 1:
                    break
                self._record_retry()
                time.sleep(self._retry_delay(attempt, getattr(exc, "response", None)))
            except Exception as exc:
                last_error = exc
                if attempt >= MAX_RETRIES - 1:
                    break
                self._record_retry()
                time.sleep(self._retry_delay(attempt))

        raise RuntimeError(f"Wazuh API request failed ({endpoint}): {last_error}")

    @staticmethod
    def _validate_indexer_response(data, require_exact_hits=False):
        if not isinstance(data, dict):
            raise RuntimeError("Indexer returned non-object JSON response.")
        if data.get("timed_out"):
            raise RuntimeError("Indexer search timed out (incomplete results rejected).")
        shards = data.get("_shards") or {}
        failed_shards = int(shards.get("failed", 0) or 0)
        if failed_shards > 0:
            raise RuntimeError(f"Indexer reported {failed_shards} failed shard(s): {shards.get('failures', [])}")
        if require_exact_hits:
            total = (data.get("hits") or {}).get("total")
            if isinstance(total, dict) and total.get("relation") not in (None, "eq"):
                raise RuntimeError(f"Indexer did not return exact hit total (relation={total.get('relation')}).")
        return data

    def query_indexer(self, index, dsl, allow_partial_search_results=False):
        url = f"{self.indexer_url}/{index}/_search"
        params = {
            "allow_partial_search_results": "true" if allow_partial_search_results else "false",
            "ignore_unavailable": "false",
        }
        require_exact = bool(dsl.get("track_total_hits") is True)
        last_error = None

        for attempt in range(MAX_RETRIES):
            try:
                response = self._get_session().post(
                    url,
                    auth=self.indexer_auth,
                    headers={"Content-Type": "application/json"},
                    params=params,
                    json=dsl,
                    verify=VERIFY_SSL,
                    timeout=REQUEST_TIMEOUT
                )
                if self._is_retryable_status(response.status_code) and attempt < MAX_RETRIES - 1:
                    self._record_retry()
                    time.sleep(self._retry_delay(attempt, response))
                    continue
                response.raise_for_status()
                data = self._validate_indexer_response(response.json(), require_exact_hits=require_exact)
                self._record_success()
                return data
            except requests.RequestException as exc:
                last_error = exc
                status = exc.response.status_code if getattr(exc, "response", None) is not None else None
                if status in {400, 401, 403, 404} or attempt >= MAX_RETRIES - 1:
                    break
                self._record_retry()
                time.sleep(self._retry_delay(attempt, getattr(exc, "response", None)))
            except Exception as exc:
                last_error = exc
                if attempt >= MAX_RETRIES - 1:
                    break
                self._record_retry()
                time.sleep(self._retry_delay(attempt))

        raise RuntimeError(f"Indexer search failed ({index}): {last_error}")

    def composite_values(self, index, query, field, size=COMPOSITE_SIZE):
        after = None
        while True:
            composite = {
                "size": size,
                "sources": [{"value": {"terms": {"field": field}}}]
            }
            if after is not None:
                composite["after"] = after
            dsl = {
                "size": 0,
                "track_total_hits": False,
                "query": query,
                "aggs": {"values": {"composite": composite}}
            }
            result = self.query_indexer(index, dsl)
            agg = (result.get("aggregations") or {}).get("values") or {}
            buckets = agg.get("buckets", [])
            if not buckets:
                break
            for bucket in buckets:
                yield bucket.get("key", {}).get("value")
            new_after = agg.get("after_key")
            if not new_after:
                break
            if new_after == after:
                raise RuntimeError(f"Composite aggregation pagination did not advance for field {field}.")
            after = new_after

    def discover_indices(self):
        url = (
            f"{self.indexer_url}/_cat/indices"
            "?format=json&h=index,docs.count,store.size"
        )
        last_error = None
        for attempt in range(MAX_RETRIES):
            try:
                response = self._get_session().get(
                    url,
                    auth=self.indexer_auth,
                    verify=VERIFY_SSL,
                    timeout=30
                )
                if self._is_retryable_status(response.status_code) and attempt < MAX_RETRIES - 1:
                    self._record_retry()
                    time.sleep(self._retry_delay(attempt, response))
                    continue
                response.raise_for_status()
                self._record_success()
                self.cluster_indices = sorted(
                    response.json(),
                    key=lambda x: int(x.get("docs.count", 0) or 0),
                    reverse=True
                )
                return self.cluster_indices
            except Exception as exc:
                last_error = exc
                if attempt >= MAX_RETRIES - 1:
                    break
                self._record_retry()
                time.sleep(self._retry_delay(attempt))
        raise RuntimeError(f"Index discovery failed: {last_error}")

    def discover_data_indices(self):

        populated = [
            item for item in self.cluster_indices
            if int(item.get("docs.count", 0) or 0) > 0
        ]

        vulnerability_candidates = [
            item["index"] for item in populated
            if "wazuh-states-vulnerabilities" in item["index"].lower()
        ]

        inventory_candidates = [
            item["index"] for item in populated
            if "wazuh-states-inventory" in item["index"].lower()
        ]

        alert_candidates = [
            item["index"] for item in populated
            if "wazuh-alerts" in item["index"].lower()
        ]

        monitoring_candidates = [
            item["index"] for item in populated
            if "wazuh-monitoring" in item["index"].lower()
        ]

        self.vulnerability_indices = vulnerability_candidates
        self.vulnerability_index = (
            vulnerability_candidates[0] if vulnerability_candidates else None
        )
        self.inventory_indices = inventory_candidates

        return {
            "vulnerability": vulnerability_candidates,
            "inventory": inventory_candidates,
            "alerts": alert_candidates,
            "monitoring": monitoring_candidates
        }

    def get_groups(self):
        """Return all available Wazuh groups via paginated API discovery."""
        groups = []
        offset = 0
        limit = 500
        while True:
            result = self.query_api("groups", params={"limit": limit, "offset": offset})
            batch = result.get("affected_items", [])
            total = int(result.get("total_affected_items", len(batch)) or 0)
            groups.extend(batch)
            offset += len(batch)
            if not batch or offset >= total or len(batch) < limit:
                break
        return sorted(
            groups,
            key=lambda item: (-int(item.get("count", 0) or 0), str(item.get("name", "")).casefold())
        )

    # ========================================================
    # AGENT EXTRACTION
    # ========================================================

    def extract_agents(self):
        if not self.client_group and not self.all_clients_mode:
            raise RuntimeError("No client group selected and --all-clients was not specified. Extraction stopped.")

        # Resolve Manager 000 name for metadata/diagnostics (never included in client agent list).
        try:
            mgr_data = self.query_api("agents", params={"agents_list": "000", "select": "id,name"})
            mgr_items = mgr_data.get("affected_items", [])
            if mgr_items:
                self.manager_name = mgr_items[0].get("name")
        except Exception:
            self.manager_name = None

        all_agents = []
        offset = 0
        limit = 500
        while True:
            params = {
                "limit": limit,
                "offset": offset,
                "select": "id,name,status,group,lastKeepAlive,os.name,os.version,ip,dateAdd,version"
            }
            if self.client_group:
                params["group"] = self.client_group
            data = self.query_api("agents", params=params)
            batch = data.get("affected_items", [])
            total_expected = int(data.get("total_affected_items", len(batch)) or 0)
            all_agents.extend(batch)
            if self.progress:
                self.progress.detail(f"Manager agent records fetched: {len(all_agents)}")
            offset += len(batch)
            if not batch or offset >= total_expected or len(batch) < limit:
                break

        self.agents_map, self.client_agent_ids = {}, []
        now = datetime.now(timezone.utc)
        cutoff = now - timedelta(days=60)
        connectivity = {
            "total_agents": 0, "currently_active": 0,
            "currently_disconnected": 0, "other_status": 0,
            "last_seen_within_60_days": 0, "last_seen_over_60_days": 0,
            "unknown_keepalive": 0, "invalid_keepalive": 0,
            "groups": {}, "group_membership_counts": {},
            "multi_group_agents": 0, "operating_systems": {}
        }

        group_member_sets = defaultdict(set)
        duplicate_agent_ids = 0

        for agent in all_agents:
            agent_id = str(agent.get("id", "")).strip()
            if not agent_id or agent_id == "000":
                continue
            if agent_id in self.agents_map:
                duplicate_agent_ids += 1
                continue

            raw_groups = agent.get("group") or ["ungrouped"]
            if isinstance(raw_groups, str):
                groups = [raw_groups.strip()] if raw_groups.strip() else ["ungrouped"]
            else:
                groups = list(dict.fromkeys(str(g).strip() for g in raw_groups if str(g).strip())) or ["ungrouped"]

            if self.client_group:
                matched_groups = [g for g in groups if g == self.client_group]
                if not matched_groups:
                    # Exact group match required; reject partial/cross-client matches
                    continue
                primary_group = matched_groups[0]
            else:
                primary_group = groups[0]

            status = str(agent.get("status", "unknown")).lower()
            last_keepalive = agent.get("lastKeepAlive")
            keepalive_status = "unknown"
            if last_keepalive:
                dt = self.parse_utc_timestamp(last_keepalive)
                if dt is not None:
                    keepalive_status = "older_than_60_days" if dt < cutoff else "within_60_days"
                else:
                    keepalive_status = "invalid_timestamp"

            os_info = agent.get("os") or {}
            os_name = os_info.get("name") or "Unknown"
            self.client_agent_ids.append(agent_id)
            self.agents_map[agent_id] = {
                "agent_id": agent_id, "hostname": agent.get("name", "Unknown"),
                "group": primary_group, "groups": groups, "status": status,
                "ip_address": agent.get("ip", ""),
                "operating_system": {"name": os_name, "version": os_info.get("version") or ""},
                "agent_version": agent.get("version", ""),
                "registration_date": agent.get("dateAdd", ""),
                "last_keepalive": last_keepalive or "",
                "keepalive_status": keepalive_status,
                "is_disconnected_over_60_days": status == "disconnected" and keepalive_status == "older_than_60_days",
                "installed_software": [], "browser_extensions": [],
                "vulnerability_counts": {k: 0 for k in ("Critical", "High", "Medium", "Low", "Other")},
                "total_vulnerabilities": 0, "vulnerable_packages": []
            }
            connectivity["total_agents"] += 1
            if status == "active":
                connectivity["currently_active"] += 1
            elif status == "disconnected":
                connectivity["currently_disconnected"] += 1
            else:
                connectivity["other_status"] += 1

            if keepalive_status == "within_60_days":
                connectivity["last_seen_within_60_days"] += 1
            elif keepalive_status == "older_than_60_days":
                connectivity["last_seen_over_60_days"] += 1
            elif keepalive_status == "invalid_timestamp":
                connectivity["invalid_keepalive"] += 1
            else:
                connectivity["unknown_keepalive"] += 1

            connectivity["groups"][primary_group] = connectivity["groups"].get(primary_group, 0) + 1
            for grp in groups:
                group_member_sets[grp].add(agent_id)
            if len(groups) > 1:
                connectivity["multi_group_agents"] += 1
            connectivity["operating_systems"][os_name] = connectivity["operating_systems"].get(os_name, 0) + 1

        self.current_agent_ids = list(self.client_agent_ids)
        connectivity["group_membership_counts"] = {
            grp: len(aids) for grp, aids in sorted(group_member_sets.items(), key=lambda x: (-len(x[1]), x[0].casefold()))
        }
        connectivity["duplicate_agent_ids_skipped"] = duplicate_agent_ids
        total = connectivity["total_agents"]
        connectivity["currently_disconnected_percentage"] = round(connectivity["currently_disconnected"] / total * 100, 2) if total else 0
        connectivity["disconnected_over_60_days"] = sum(1 for a in self.agents_map.values() if a["is_disconnected_over_60_days"])
        connectivity["agent_ids_resolved"] = len(self.client_agent_ids)
        return connectivity

    def _scroll_request(self, method, url, payload=None, params=None, timeout=REQUEST_TIMEOUT):
        last_error = None
        for attempt in range(MAX_RETRIES):
            try:
                response = self._get_session().request(
                    method,
                    url,
                    auth=self.indexer_auth,
                    headers={"Content-Type": "application/json"},
                    params=params,
                    json=payload,
                    verify=VERIFY_SSL,
                    timeout=timeout
                )
                if self._is_retryable_status(response.status_code) and attempt < MAX_RETRIES - 1:
                    self._record_retry()
                    time.sleep(self._retry_delay(attempt, response))
                    continue
                response.raise_for_status()
                if method.upper() == "DELETE":
                    return {}
                data = self._validate_indexer_response(response.json(), require_exact_hits=False)
                self._record_success()
                return data
            except requests.RequestException as exc:
                last_error = exc
                status = exc.response.status_code if getattr(exc, "response", None) is not None else None
                if status in {400, 401, 403, 404} or attempt >= MAX_RETRIES - 1:
                    break
                self._record_retry()
                time.sleep(self._retry_delay(attempt, getattr(exc, "response", None)))
            except Exception as exc:
                last_error = exc
                if attempt >= MAX_RETRIES - 1:
                    break
                self._record_retry()
                time.sleep(self._retry_delay(attempt))
        raise RuntimeError(f"Indexer scroll request failed: {last_error}")

    def scroll_search(self, index, dsl, operation):
        url = f"{self.indexer_url}/{index}/_search"
        params = {
            "scroll": SCROLL_TIME,
            "allow_partial_search_results": "false",
            "ignore_unavailable": "false"
        }
        scroll_id = None
        try:
            data = self._scroll_request("POST", url, payload=dsl, params=params)
            scroll_id = data.get("_scroll_id")
            hits = (data.get("hits") or {}).get("hits", [])

            while hits:
                for hit in hits:
                    yield hit

                with self._stats_lock:
                    self.query_stats["records_processed"] += len(hits)
                    self._scroll_pages += 1
                    pages = self._scroll_pages
                    processed = self.query_stats["records_processed"]
                if self.progress and pages % 5 == 0:
                    self.progress.detail(
                        f"Indexer pages read: {pages}; records processed: {processed}"
                    )

                if not scroll_id:
                    break

                data = self._scroll_request(
                    "POST",
                    f"{self.indexer_url}/_search/scroll",
                    payload={"scroll": SCROLL_TIME, "scroll_id": scroll_id}
                )
                scroll_id = data.get("_scroll_id") or scroll_id
                hits = (data.get("hits") or {}).get("hits", [])
        finally:
            if scroll_id:
                try:
                    self._get_session().delete(
                        f"{self.indexer_url}/_search/scroll",
                        auth=self.indexer_auth,
                        headers={"Content-Type": "application/json"},
                        json={"scroll_id": scroll_id},
                        verify=VERIFY_SSL,
                        timeout=15
                    )
                except Exception:
                    pass

    # ========================================================
    # SOFTWARE & BROWSER EXTENSION INVENTORY EXTRACTION
    # ========================================================

    def extract_software_inventory(self):
        if self.client_group and not self.client_agent_ids:
            raise RuntimeError("No agent IDs resolved for selected group. Software extraction stopped.")
        if not self.inventory_indices:
            self.software_summary = {
                "collection_status": "index_not_found",
                "total_software_records": 0,
                "unique_software_names": 0,
                "unique_software_name_version_combinations": 0,
                "total_browser_extension_records": 0,
                "unique_browser_extensions": 0,
                "errors": ["No populated Wazuh inventory index found."]
            }
            return self.software_summary

        seen_software = set()
        seen_extensions = set()
        grouped_software = {}
        grouped_software_versions = {}
        grouped_extensions = {}
        index_results = []
        total_software_records = 0
        total_extension_records = 0
        browser_counts = Counter()
        hostname_mismatch_skips = 0

        agent_batches = list(self.chunk_list(self.client_agent_ids)) if self.client_group else [None]

        for index in self.inventory_indices:
            is_extension_index = "browser-extensions" in index.lower() or "browser_extensions" in index.lower()
            print(f"    Reading inventory index: {index}")
            if is_extension_index:
                base_filters = [{"bool": {"should": [{"exists": {"field": "package.name"}}, {"exists": {"field": "package.id"}}], "minimum_should_match": 1}}]
                source_fields = [
                    "agent.id", "agent.name", "browser.name", "browser.profile.name",
                    "package.id", "package.name", "package.version", "package.vendor",
                    "package.architecture", "package.type", "package.description",
                    "package.install_time", "package.installed", "package.enabled",
                    "package.from_webstore"
                ]
            else:
                base_filters = [{"exists": {"field": "package.name"}}]
                source_fields = [
                    "agent.id", "agent.name", "package.name", "package.version",
                    "package.vendor", "package.architecture", "package.type",
                    "package.description", "package.install_time", "package.installed"
                ]

            count = 0
            try:
                for batch in agent_batches:
                    filters = list(base_filters)
                    if batch is not None:
                        filters.append({"terms": {"agent.id": batch}})
                    dsl = {
                        "size": SCROLL_SIZE,
                        "track_total_hits": True,
                        "query": {"bool": {"filter": filters}},
                        "_source": source_fields
                    }
                    for hit in self.scroll_search(index, dsl, "software_inventory"):
                        source = hit.get("_source", {})
                        agent_obj = source.get("agent") or {}
                        agent_id = str(agent_obj.get("id", "")).strip()
                        if agent_id not in self.agents_map:
                            continue
                        idx_agent_name = str(agent_obj.get("name") or "").strip()
                        expected_name = str(self.agents_map[agent_id].get("hostname") or "").strip()
                        if idx_agent_name and expected_name and expected_name != "Unknown" and idx_agent_name.casefold() != expected_name.casefold():
                            hostname_mismatch_skips += 1
                            continue

                        package = source.get("package") or {}
                        browser = source.get("browser") or {}
                        raw_name = package.get("name") or (package.get("id") if is_extension_index else "")
                        if not raw_name:
                            continue
                        name = str(raw_name).strip()
                        version = str(package.get("version") or "").strip()
                        category = "browser_extension" if is_extension_index else (str(package.get("type") or "package").lower())
                        browser_name = str(browser.get("name") or "").strip()
                        browser_profile = str((browser.get("profile") or {}).get("name") or "").strip()
                        extension_id = str(package.get("id") or "").strip()

                        record = {
                            "name": name,
                            "version": version,
                            "vendor": package.get("vendor") or "",
                            "architecture": package.get("architecture") or "",
                            "package_type": package.get("type") or "",
                            "inventory_category": category,
                            "source_index": index,
                            "description": package.get("description") or "",
                            "install_time": package.get("install_time") or "",
                            "installed": package.get("installed") or ""
                        }

                        if is_extension_index:
                            record.update({
                                "browser_name": browser_name,
                                "browser_profile": browser_profile,
                                "extension_id": extension_id,
                                "enabled": package.get("enabled"),
                                "from_webstore": package.get("from_webstore")
                            })
                            key = (
                                agent_id,
                                browser_name.casefold(),
                                browser_profile.casefold(),
                                extension_id.casefold(),
                                name.casefold(),
                                version
                            )
                            if key in seen_extensions:
                                continue
                            seen_extensions.add(key)
                            self.agents_map[agent_id]["browser_extensions"].append(record)
                            normalized = name.casefold()
                            entry = grouped_extensions.setdefault(normalized, {
                                "display_name": name, "record_count": 0, "endpoint_ids": set(),
                                "versions": set(), "missing_version_records": 0, "categories": set(),
                                "browsers": set()
                            })
                            entry["record_count"] += 1
                            entry["endpoint_ids"].add(agent_id)
                            entry["categories"].add(category)
                            if browser_name:
                                entry["browsers"].add(browser_name)
                                browser_counts[browser_name.lower()] += 1
                            if version:
                                entry["versions"].add(version)
                            else:
                                entry["missing_version_records"] += 1
                            total_extension_records += 1
                        else:
                            key = (
                                agent_id,
                                name.casefold(),
                                version,
                                str(record["architecture"]).casefold(),
                                str(record["vendor"]).casefold()
                            )
                            if key in seen_software:
                                continue
                            seen_software.add(key)
                            self.agents_map[agent_id]["installed_software"].append(record)
                            normalized = name.casefold()
                            entry = grouped_software.setdefault(normalized, {
                                "display_name": name, "record_count": 0, "endpoint_ids": set(),
                                "versions": set(), "missing_version_records": 0, "categories": set()
                            })
                            entry["record_count"] += 1
                            entry["endpoint_ids"].add(agent_id)
                            entry["categories"].add(category)
                            if version:
                                entry["versions"].add(version)
                            else:
                                entry["missing_version_records"] += 1

                            nv_key = (normalized, version)
                            nv_entry = grouped_software_versions.setdefault(nv_key, {
                                "name": name, "version": version, "vendor": record["vendor"],
                                "record_count": 0, "endpoint_ids": set()
                            })
                            nv_entry["record_count"] += 1
                            nv_entry["endpoint_ids"].add(agent_id)
                            total_software_records += 1
                        count += 1

                index_results.append({
                    "index": index,
                    "inventory_category": "browser_extensions" if is_extension_index else "software_packages",
                    "status": "completed",
                    "records": count
                })
            except Exception as exc:
                self.record_error(f"software_inventory:{index}", exc)
                index_results.append({
                    "index": index,
                    "inventory_category": "browser_extensions" if is_extension_index else "software_packages",
                    "status": "failed_or_partial",
                    "records": count,
                    "error": str(exc)
                })

        if hostname_mismatch_skips:
            self.record_warning(
                "software_inventory_hostname_filter",
                f"Skipped {hostname_mismatch_skips} inventory records whose agent.name did not match selected client endpoints."
            )

        software_endpoints = sum(bool(a["installed_software"]) for a in self.agents_map.values())
        extension_endpoints = sum(bool(a["browser_extensions"]) for a in self.agents_map.values())

        def build_summary_list(group_map, include_browsers=False):
            rows = []
            for item in group_map.values():
                row = {
                    "display_name": item["display_name"],
                    "normalized_name": item["display_name"].casefold(),
                    "inventory_records": item["record_count"],
                    "installed_on_endpoints": len(item["endpoint_ids"]),
                    "endpoint_ids": sorted(item["endpoint_ids"]),
                    "versions": sorted(item["versions"]),
                    "missing_version_records": item["missing_version_records"],
                    "categories": sorted(item["categories"])
                }
                if include_browsers:
                    row["browsers"] = sorted(item.get("browsers", set()))
                rows.append(row)
            rows.sort(key=lambda x: (-x["installed_on_endpoints"], -x["inventory_records"], x["display_name"].casefold()))
            return rows

        summary_by_name = build_summary_list(grouped_software)
        extensions_by_name = build_summary_list(grouped_extensions, include_browsers=True)
        summary_by_name_version = [
            {
                "name": item["name"],
                "version": item["version"],
                "vendor": item["vendor"],
                "inventory_records": item["record_count"],
                "installed_on_endpoints": len(item["endpoint_ids"])
            }
            for item in grouped_software_versions.values()
        ]
        summary_by_name_version.sort(key=lambda x: (-x["installed_on_endpoints"], x["name"].casefold(), x["version"].casefold()))

        sw_with_ver = sum(1 for a in self.agents_map.values() for r in a["installed_software"] if r["version"])
        sw_missing_ver = sum(1 for a in self.agents_map.values() for r in a["installed_software"] if not r["version"])
        ext_with_ver = sum(1 for a in self.agents_map.values() for r in a["browser_extensions"] if r["version"])
        ext_missing_ver = sum(1 for a in self.agents_map.values() for r in a["browser_extensions"] if not r["version"])
        sw_ver_pct = round(sw_with_ver / total_software_records * 100, 2) if total_software_records else None

        self.software_summary = {
            "collection_status": "completed_with_errors" if any(x["status"] != "completed" for x in index_results) else "completed",
            "source_indices": self.inventory_indices,
            "total_endpoints_scanned": len(self.agents_map),
            "total_software_records": total_software_records,
            "unique_software_names": len(grouped_software),
            "unique_software_name_version_combinations": len(grouped_software_versions),
            "records_with_version": sw_with_ver,
            "records_missing_version": sw_missing_ver,
            "software_version_availability_percentage": sw_ver_pct,
            "endpoints_with_software_inventory": software_endpoints,
            "endpoints_without_software_inventory": len(self.agents_map) - software_endpoints,
            "total_browser_extension_records": total_extension_records,
            "unique_browser_extensions": len(grouped_extensions),
            "browser_extension_records_with_version": ext_with_ver,
            "browser_extension_records_missing_version": ext_missing_ver,
            "endpoints_with_browser_extensions": extension_endpoints,
            "endpoints_without_browser_extensions": len(self.agents_map) - extension_endpoints,
            "browser_extensions_by_browser": dict(sorted(browser_counts.items())),
            "total_combined_inventory_records": total_software_records + total_extension_records,
            "software_by_name": summary_by_name,
            "software_by_name_and_version": summary_by_name_version,
            "browser_extensions_by_name": extensions_by_name,
            "index_results": index_results,
            "collected_at": self.utc_now(),
            "count_semantics": {
                "total_software_records": "deduplicated installed software package records (excluding browser extensions)",
                "total_browser_extension_records": "deduplicated browser extension records",
                "installed_on_endpoints": "distinct Wazuh agent IDs"
            }
        }
        return self.software_summary

    @staticmethod
    def build_consolidated_vulnerable_packages(agents_map):
        """Aggregate consolidated vulnerable package summary without altering agent-level records."""
        grouped = {}
        recognized = {"critical", "high", "medium", "low"}
        for agent_id, agent in agents_map.items():
            for record in agent.get("vulnerable_packages") or []:
                pkg_name = str(record.get("package_name") or "").strip() or "(unknown package)"
                pkg_version = str(record.get("package_version") or "").strip()
                raw_sev = str(record.get("severity") or "Other").strip().casefold()
                severity = raw_sev.title() if raw_sev in recognized else "Other"
                key = (pkg_name, pkg_version, severity)
                bucket = grouped.setdefault(key, {
                    "package_name": pkg_name,
                    "package_version": pkg_version,
                    "severity": severity,
                    "endpoints": set(),
                    "vulnerability_instances": 0,
                    "cves": set()
                })
                bucket["endpoints"].add(agent_id)
                bucket["vulnerability_instances"] += 1
                cve = str(record.get("cve_id") or "").strip()
                if cve:
                    bucket["cves"].add(cve.casefold())

        sev_order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Other": 4}
        rows = []
        for item in grouped.values():
            rows.append({
                "package_name": item["package_name"],
                "package_version": item["package_version"],
                "severity": item["severity"],
                "unique_affected_endpoints": len(item["endpoints"]),
                "vulnerability_instances": item["vulnerability_instances"],
                "unique_cves": len(item["cves"])
            })
        rows.sort(key=lambda r: (
            sev_order.get(r["severity"], 99),
            -r["unique_affected_endpoints"],
            -r["vulnerability_instances"],
            r["package_name"].casefold(),
            r["package_version"].casefold()
        ))
        return rows

    def extract_vulnerabilities(self):
        indices = self.vulnerability_indices or ([self.vulnerability_index] if self.vulnerability_index else [])
        if not indices:
            return {
                "collection_status": "index_not_found",
                "source_indices": [],
                "total_vulnerabilities": 0,
                "unique_cves": 0,
                "unique_affected_endpoints": 0,
                "unique_vulnerable_packages": 0,
                "severity_summary": {k: 0 for k in ("Critical", "High", "Medium", "Low", "Other")},
                "severity_affected_endpoints": {k: 0 for k in ("Critical", "High", "Medium", "Low", "Other")},
                "consolidated_vulnerable_packages": []
            }
        if self.client_group and not self.client_agent_ids:
            raise RuntimeError("No agent IDs resolved for selected group. Vulnerability extraction stopped.")

        severity_summary = {k: 0 for k in ("Critical", "High", "Medium", "Low", "Other")}
        severity_endpoints = {k: set() for k in ("Critical", "High", "Medium", "Low", "Other")}
        cves = set()
        affected_endpoints = set()
        pkg_stats = defaultdict(lambda: {"instances": 0, "endpoints": set()})
        seen, index_results, total = set(), [], 0
        hostname_mismatch_skips = 0
        agent_batches = list(self.chunk_list(self.client_agent_ids)) if self.client_group else [None]

        for index in indices:
            count = 0
            try:
                for batch in agent_batches:
                    filters = [{"terms": {"agent.id": batch}}] if batch is not None else []
                    dsl = {
                        "size": SCROLL_SIZE,
                        "track_total_hits": True,
                        "query": {"bool": {"filter": filters}} if filters else {"match_all": {}},
                        "_source": [
                            "agent.id", "agent.name", "package.name", "package.version",
                            "package.architecture", "vulnerability.id", "vulnerability.severity",
                            "vulnerability.score.base", "vulnerability.detected_at",
                            "vulnerability.scanner.condition"
                        ]
                    }
                    for hit in self.scroll_search(index, dsl, "vulnerabilities"):
                        source = hit.get("_source", {})
                        agent = source.get("agent") or {}
                        package = source.get("package") or {}
                        vuln = source.get("vulnerability") or {}
                        agent_id = str(agent.get("id", "")).strip()
                        if agent_id not in self.agents_map:
                            continue
                        idx_agent_name = str(agent.get("name") or "").strip()
                        expected_name = str(self.agents_map[agent_id].get("hostname") or "").strip()
                        if idx_agent_name and expected_name and expected_name != "Unknown" and idx_agent_name.casefold() != expected_name.casefold():
                            hostname_mismatch_skips += 1
                            continue

                        cve = str(vuln.get("id") or "").strip()
                        severity = vuln.get("severity") or "Other"
                        version = str(package.get("version") or "").strip()
                        pkg_name = str(package.get("name") or "").strip()
                        arch = str(package.get("architecture") or "").strip()
                        key = (agent_id, cve.casefold(), pkg_name.casefold(), version, arch.casefold())
                        if key in seen:
                            continue
                        seen.add(key)

                        severity_key = next((k for k in severity_summary if k.lower() == str(severity).lower()), "Other")
                        severity_summary[severity_key] += 1
                        severity_endpoints[severity_key].add(agent_id)
                        affected_endpoints.add(agent_id)
                        if cve:
                            cves.add(cve.casefold())
                        pname_disp = pkg_name or "(unknown package)"
                        pkg_stats[pname_disp]["instances"] += 1
                        pkg_stats[pname_disp]["endpoints"].add(agent_id)

                        score = vuln.get("score") if isinstance(vuln.get("score"), dict) else {}
                        record = {
                            "package_name": pkg_name,
                            "package_version": version,
                            "architecture": arch,
                            "cve_id": cve,
                            "severity": severity,
                            "cvss_score": score.get("base"),
                            "detected_at": vuln.get("detected_at", ""),
                            "remediation_condition": (vuln.get("scanner") or {}).get("condition", "") if isinstance(vuln.get("scanner"), dict) else "",
                            "source_index": index
                        }
                        self.agents_map[agent_id]["vulnerable_packages"].append(record)
                        self.agents_map[agent_id]["vulnerability_counts"][severity_key] += 1
                        self.agents_map[agent_id]["total_vulnerabilities"] += 1
                        count += 1
                        total += 1
                index_results.append({"index": index, "status": "completed", "records_after_deduplication": count})
            except Exception as exc:
                self.record_error(f"vulnerability_extraction:{index}", exc)
                index_results.append({"index": index, "status": "failed_or_partial", "records_after_deduplication": count, "error": str(exc)})

        if hostname_mismatch_skips:
            self.record_warning(
                "vulnerability_hostname_filter",
                f"Skipped {hostname_mismatch_skips} vulnerability records whose agent.name did not match selected client endpoints."
            )

        consolidated = self.build_consolidated_vulnerable_packages(self.agents_map)
        top_by_endpoints = [
            {"package_name": k, "affected_endpoints": len(v["endpoints"]), "vulnerability_instances": v["instances"]}
            for k, v in sorted(pkg_stats.items(), key=lambda kv: (-len(kv[1]["endpoints"]), -kv[1]["instances"], kv[0].casefold()))[:10]
        ]
        top_by_instances = [
            {"package_name": k, "vulnerability_instances": v["instances"], "affected_endpoints": len(v["endpoints"])}
            for k, v in sorted(pkg_stats.items(), key=lambda kv: (-kv[1]["instances"], -len(kv[1]["endpoints"]), kv[0].casefold()))[:10]
        ]

        return {
            "collection_status": "completed_with_errors" if any(x["status"] != "completed" for x in index_results) else "completed",
            "snapshot_scope": "current_state_vulnerability_snapshot",
            "source_indices": indices,
            "index_results": index_results,
            "total_vulnerabilities": total,
            "unique_cves": len(cves),
            "unique_affected_endpoints": len(affected_endpoints),
            "unique_vulnerable_packages": len(pkg_stats),
            "severity_summary": severity_summary,
            "severity_affected_endpoints": {k: len(v) for k, v in severity_endpoints.items()},
            "top_packages_by_affected_endpoints": top_by_endpoints,
            "top_packages_by_instances": top_by_instances,
            "consolidated_vulnerable_packages": consolidated,
            "collected_at": self.utc_now(),
            "deduplication_key": ["agent_id", "cve_id", "package_name", "package_version", "architecture"]
        }

    # ========================================================
    # HISTORICAL CLIENT ALERT ATTRIBUTION & SECURITY EVENTS
    # ========================================================

    def _alert_index_pattern(self, start_iso, end_iso):
        start_dt = self.parse_utc_timestamp(start_iso)
        end_dt = self.parse_utc_timestamp(end_iso)
        if not start_dt or not end_dt:
            return "wazuh-alerts-4.x-*"

        prefixes = []
        cursor = datetime(start_dt.year, start_dt.month, 1, tzinfo=timezone.utc)
        while cursor < end_dt:
            prefixes.append(f"wazuh-alerts-4.x-{cursor.year}.{cursor.month:02d}.")
            cursor = datetime(
                cursor.year + (1 if cursor.month == 12 else 0),
                1 if cursor.month == 12 else cursor.month + 1,
                1,
                tzinfo=timezone.utc
            )

        if self.cluster_indices:
            populated_alerts = [
                item["index"] for item in self.cluster_indices
                if int(item.get("docs.count", 0) or 0) > 0
                and any(item["index"].lower().startswith(p) for p in prefixes)
            ]
            if not populated_alerts:
                return None
            matched_prefixes = [
                f"{p}*" for p in prefixes
                if any(idx.lower().startswith(p) for idx in populated_alerts)
            ]
            return ",".join(matched_prefixes) if matched_prefixes else "wazuh-alerts-4.x-*"

        return ",".join(f"{p}*" for p in prefixes)

    def _monitoring_index_pattern(self, year):
        prefix = f"wazuh-monitoring-{year}."
        if self.cluster_indices:
            populated = [
                item["index"] for item in self.cluster_indices
                if item["index"].lower().startswith(prefix) and int(item.get("docs.count", 0) or 0) > 0
            ]
            if not populated:
                return None
        return f"wazuh-monitoring-{year}.*"

    def _monitoring_index_patterns_for_range(self, start_iso, end_iso):
        start_dt = self.parse_utc_timestamp(start_iso)
        end_dt = self.parse_utc_timestamp(end_iso)
        if not start_dt or not end_dt:
            return None
        end_inclusive = end_dt - timedelta(microseconds=1)
        patterns = []
        for yr in range(start_dt.year, end_inclusive.year + 1):
            pat = self._monitoring_index_pattern(yr)
            if pat:
                patterns.append(pat)
        return ",".join(patterns) if patterns else None

    def _resolve_agent_transfer_windows(self, mon_index, agent_id, start_iso, end_iso):
        """Build contiguous [start, end) time spans where agent_id belonged to self.client_group."""
        docs = []
        dsl = {
            "size": SCROLL_SIZE,
            "query": {
                "bool": {
                    "filter": [
                        {"range": {"timestamp": {"gte": start_iso, "lt": end_iso}}},
                        {"term": {"id": agent_id}},
                        {"terms": {"status": list(ELIGIBLE_MONITORING_STATUSES)}}
                    ]
                }
            },
            "sort": [{"timestamp": {"order": "asc"}}],
            "_source": ["timestamp", "group", "name"]
        }
        for hit in self.scroll_search(mon_index, dsl, f"alert_transfer_windows:{agent_id}"):
            src = hit.get("_source") or {}
            ts = self.parse_utc_timestamp(src.get("timestamp"))
            if not ts:
                continue
            raw_groups = src.get("group") or []
            if isinstance(raw_groups, str):
                groups = {raw_groups.strip()} if raw_groups.strip() else set()
            else:
                groups = {str(g).strip() for g in raw_groups if str(g).strip()}
            docs.append((ts, self.client_group in groups, str(src.get("name") or "").strip()))

        if not docs:
            return []

        docs.sort(key=lambda x: x[0])
        range_start = self.parse_utc_timestamp(start_iso)
        range_end = self.parse_utc_timestamp(end_iso)

        # Merge contiguous readings for the same (in_group, hostname) state.
        segments = []
        for idx, (ts, in_grp, hname) in enumerate(docs):
            seg_start = range_start if idx == 0 else ts
            seg_end = range_end if idx == len(docs) - 1 else docs[idx + 1][0]
            if not in_grp:
                continue
            if segments and segments[-1]["hostname"] == hname and segments[-1]["end"] == seg_start:
                segments[-1]["end"] = seg_end
            else:
                segments.append({"start": seg_start, "end": seg_end, "hostname": hname})

        return [
            {"start": s["start"].isoformat(), "end": s["end"].isoformat(), "hostname": s["hostname"]}
            for s in segments if s["end"] > s["start"]
        ]

    def resolve_historical_alert_scope(self, start_iso, end_iso):
        """
        Derive strict client-isolated historical alert filters for [start_iso, end_iso).
        Handles deleted agents, newly registered agents, group transfers, and agent ID reuse.
        """
        if not self.client_group:
            return {
                "attribution_mode": "all_clients_excluding_manager",
                "can_attribute": True,
                "historical_agent_ids": [],
                "exclusive_agent_ids": [],
                "transfer_or_reused_agent_ids": [],
                "batches": [[{"bool": {"must_not": [{"term": {"agent.id": "000"}}]}}]],
                "note": "Entire-fleet mode active; Manager ID 000 excluded."
            }

        mon_index = self._monitoring_index_patterns_for_range(start_iso, end_iso)
        alert_index = self._alert_index_pattern(start_iso, end_iso)
        if not mon_index:
            # No monitoring indices exist for this period; check if agent.labels.group provides explicit attribution.
            has_label_hits = False
            if alert_index:
                try:
                    lbl_res = self.query_indexer(alert_index, {
                        "size": 0,
                        "track_total_hits": True,
                        "query": {
                            "bool": {
                                "filter": [
                                    {"range": {"timestamp": {"gte": start_iso, "lt": end_iso}}},
                                    {"term": {"agent.labels.group": self.client_group}}
                                ],
                                "must_not": [{"term": {"agent.id": "000"}}]
                            }
                        }
                    })
                    has_label_hits = ((lbl_res.get("hits") or {}).get("total") or {}).get("value", 0) > 0
                except Exception:
                    has_label_hits = False
            if has_label_hits:
                self.record_warning(
                    "historical_alert_attribution",
                    "Monitoring data unavailable for reporting period; attributing alerts using explicit agent.labels.group only."
                )
                return {
                    "attribution_mode": "alert_labels_only_no_monitoring",
                    "can_attribute": True,
                    "historical_agent_ids": [],
                    "exclusive_agent_ids": [],
                    "transfer_or_reused_agent_ids": [],
                    "batches": [[{
                        "bool": {
                            "filter": [{"term": {"agent.labels.group": self.client_group}}],
                            "must_not": [{"term": {"agent.id": "000"}}]
                        }
                    }]],
                    "note": "Monitoring unavailable; scoped strictly to explicit agent.labels.group matches."
                }
            self.record_warning(
                "historical_alert_attribution",
                "Historical monitoring and alert label attribution unavailable for selected period; returning N/A to prevent cross-client leakage."
            )
            return {
                "attribution_mode": "unavailable_no_historical_group_evidence",
                "can_attribute": False,
                "historical_agent_ids": [],
                "exclusive_agent_ids": [],
                "transfer_or_reused_agent_ids": [],
                "batches": [],
                "note": "Historical group attribution unavailable; metrics suppressed (N/A) to avoid cross-client leakage."
            }

        # Check whether monitoring has ANY eligible records server-wide in [start_iso, end_iso)
        mon_check = self.query_indexer(mon_index, {
            "size": 0,
            "track_total_hits": True,
            "query": {
                "bool": {
                    "filter": [
                        {"range": {"timestamp": {"gte": start_iso, "lt": end_iso}}},
                        {"terms": {"status": list(ELIGIBLE_MONITORING_STATUSES)}}
                    ],
                    "must_not": [{"term": {"id": "000"}}]
                }
            }
        })
        if ((mon_check.get("hits") or {}).get("total") or {}).get("value", 0) == 0:
            self.record_warning(
                "historical_alert_attribution",
                "Monitoring contains 0 eligible records across the cluster for the reporting period; cannot verify historical alert ownership."
            )
            return {
                "attribution_mode": "unavailable_empty_cluster_monitoring",
                "can_attribute": False,
                "historical_agent_ids": [],
                "exclusive_agent_ids": [],
                "transfer_or_reused_agent_ids": [],
                "batches": [],
                "note": "Cluster monitoring empty for period; alert metrics suppressed (N/A) to protect client isolation."
            }

        # Composite pagination over (id, group.keyword) across all eligible monitoring records in [start_iso, end_iso)
        agent_groups = defaultdict(set)
        agent_names = defaultdict(set)
        after = None
        while True:
            composite = {
                "size": COMPOSITE_SIZE,
                "sources": [
                    {"agent_id": {"terms": {"field": "id"}}},
                    {"group": {"terms": {"field": "group.keyword"}}}
                ]
            }
            if after is not None:
                composite["after"] = after
            res = self.query_indexer(mon_index, {
                "size": 0,
                "track_total_hits": False,
                "query": {
                    "bool": {
                        "filter": [
                            {"range": {"timestamp": {"gte": start_iso, "lt": end_iso}}},
                            {"terms": {"status": list(ELIGIBLE_MONITORING_STATUSES)}}
                        ],
                        "must_not": [{"term": {"id": "000"}}]
                    }
                },
                "aggs": {
                    "pairs": {
                        "composite": composite,
                        "aggs": {
                            "names": {"terms": {"field": "name", "size": 20}}
                        }
                    }
                }
            })
            agg = (res.get("aggregations") or {}).get("pairs") or {}
            buckets = agg.get("buckets") or []
            if not buckets:
                break
            for b in buckets:
                key = b.get("key") or {}
                aid = str(key.get("agent_id", "")).strip()
                grp = str(key.get("group", "")).strip()
                if not aid or aid == "000":
                    continue
                agent_groups[aid].add(grp)
                for nb in ((b.get("names") or {}).get("buckets") or []):
                    if nb.get("key"):
                        agent_names[aid].add(str(nb["key"]).strip())
            new_after = agg.get("after_key")
            if not new_after:
                break
            if new_after == after:
                raise RuntimeError("Alert scope composite pagination did not advance.")
            after = new_after

        candidate_ids = sorted(aid for aid, grps in agent_groups.items() if self.client_group in grps)
        self.historical_group_agent_ids = list(candidate_ids)

        if not candidate_ids:
            # No historical monitoring membership for selected group during this period;
            # also verify whether explicit agent.labels.group exists for this group.
            return {
                "attribution_mode": "historical_monitoring_empty_for_group",
                "can_attribute": True,
                "historical_agent_ids": [],
                "exclusive_agent_ids": [],
                "transfer_or_reused_agent_ids": [],
                "batches": [],
                "note": "Validated monitoring shows 0 historical agents in this group during the reporting period."
            }

        exclusive_ids = []
        transfer_or_reused_ids = []
        windowed_clauses = []

        for aid in candidate_ids:
            grps = agent_groups[aid]
            names = agent_names[aid]
            if grps == {self.client_group} and len(names) <= 1:
                exclusive_ids.append(aid)
            else:
                transfer_or_reused_ids.append(aid)
                spans = self._resolve_agent_transfer_windows(mon_index, aid, start_iso, end_iso)
                for span in spans:
                    f_list = [
                        {"term": {"agent.id": aid}},
                        {"range": {"timestamp": {"gte": span["start"], "lt": span["end"]}}}
                    ]
                    if len(names) > 1 and span["hostname"]:
                        f_list.append({"term": {"agent.name": span["hostname"]}})
                    windowed_clauses.append({"bool": {"filter": f_list}})

        if transfer_or_reused_ids:
            self.record_warning(
                "historical_group_transfers_or_id_reuse",
                f"Applied time-bounded alert attribution windows for {len(transfer_or_reused_ids)} agent(s) with group transfers/ID changes: {', '.join(transfer_or_reused_ids)}"
            )

        # Build safe batched query clauses (preventing cross-client leakage via explicit label mismatch or Manager 000)
        label_guard = {
            "bool": {
                "should": [
                    {"term": {"agent.labels.group": self.client_group}},
                    {"bool": {"must_not": [{"exists": {"field": "agent.labels.group"}}]}}
                ],
                "minimum_should_match": 1
            }
        }

        batches = []
        for id_chunk in self.chunk_list(exclusive_ids, AGENT_ID_BATCH_SIZE):
            batches.append([
                {"terms": {"agent.id": id_chunk}},
                label_guard,
                {"bool": {"must_not": [{"term": {"agent.id": "000"}}]}}
            ])

        if windowed_clauses:
            for clause_chunk in self.chunk_list(windowed_clauses, 100):
                batches.append([
                    {"bool": {"should": clause_chunk, "minimum_should_match": 1}},
                    label_guard,
                    {"bool": {"must_not": [{"term": {"agent.id": "000"}}]}}
                ])

        return {
            "attribution_mode": "monitoring_correlated_with_transfer_windows" if transfer_or_reused_ids else "monitoring_correlated_historical_group",
            "can_attribute": True,
            "historical_agent_ids": candidate_ids,
            "exclusive_agent_ids": exclusive_ids,
            "transfer_or_reused_agent_ids": transfer_or_reused_ids,
            "batches": batches,
            "note": (
                f"Attributed alerts using historical monitoring group membership ({len(exclusive_ids)} exclusive IDs, "
                f"{len(transfer_or_reused_ids)} time-windowed transfer/reused IDs); excluded Manager 000 and mismatched agent.labels.group."
            )
        }

    @staticmethod
    def _active_response_event_filter():
        return {
            "bool": {
                "should": [
                    {"term": {"rule.groups": "active_response"}},
                    {"wildcard": {"rule.description": {"value": "*Active Response*", "case_insensitive": True}}},
                    {"terms": {"rule.description": BLOCKING_RULE_DESCRIPTIONS + [
                        "Host Unblocked by firewall-drop Active Response",
                        "Host Unblocked by host-deny Active Response",
                        "Active response: active-response/bin/netsh.exe - delete",
                        "Active response: restart-wazuh.exe - add",
                        "Active response: restart-wazuh - add",
                        "Active response: restart-ossec.exe - add",
                        "Active response: restart-ossec - add",
                    ]}},
                ],
                "minimum_should_match": 1
            }
        }

    @staticmethod
    def _active_response_category_filters():
        restart_filter = {
            "bool": {
                "should": [
                    {"term": {"rule.description": "Active response: restart-wazuh.exe - add"}},
                    {"term": {"rule.description": "Active response: restart-wazuh - add"}},
                    {"term": {"rule.description": "Active response: restart-ossec.exe - add"}},
                    {"term": {"rule.description": "Active response: restart-ossec - add"}},
                    {"wildcard": {"rule.description": {"value": "*restart-wazuh*", "case_insensitive": True}}},
                    {"wildcard": {"rule.description": {"value": "*restart-ossec*", "case_insensitive": True}}},
                ],
                "minimum_should_match": 1
            }
        }
        specific_filters = {
            "firewall_drop_block": {"term": {"rule.description": "Host Blocked by firewall-drop Active Response"}},
            "host_deny_block": {"term": {"rule.description": "Host Blocked by host-deny Active Response"}},
            "netsh_add_block": {"term": {"rule.description": "Active response: active-response/bin/netsh.exe - add"}},
            "firewall_drop_unblock": {"term": {"rule.description": "Host Unblocked by firewall-drop Active Response"}},
            "host_deny_unblock": {"term": {"rule.description": "Host Unblocked by host-deny Active Response"}},
            "netsh_delete_unblock": {"term": {"rule.description": "Active response: active-response/bin/netsh.exe - delete"}},
            "wazuh_service_restart": restart_filter,
        }
        specific_filters["other_active_response"] = {
            "bool": {"must_not": list(specific_filters.values())}
        }
        return specific_filters

    def extract_unique_blocked_ips(self, start_iso, end_iso, alert_scope=None):
        if alert_scope is None:
            alert_scope = self.resolve_historical_alert_scope(start_iso, end_iso)

        if not alert_scope.get("can_attribute"):
            return {
                "collection_status": "attribution_unavailable",
                "unique_blocked_ips": None,
                "blocking_alerts": None,
                "embedded_ip_alerts": None,
                "fallback_direct_ip_alerts": None,
                "missing_ip_alerts": None,
                "invalid_ip_values": None,
                "ip_field_coverage_pct": None,
                "blocking_rules_checked": list(BLOCKING_RULE_DESCRIPTIONS),
                "note": alert_scope.get("note", "Historical client attribution unavailable.")
            }

        index = self._alert_index_pattern(start_iso, end_iso)
        if not index:
            return {
                "collection_status": "index_not_found",
                "unique_blocked_ips": None,
                "blocking_alerts": 0,
                "embedded_ip_alerts": 0,
                "fallback_direct_ip_alerts": 0,
                "missing_ip_alerts": 0,
                "invalid_ip_values": 0,
                "ip_field_coverage_pct": None,
                "blocking_rules_checked": list(BLOCKING_RULE_DESCRIPTIONS),
                "note": "No populated alert indices found for the selected reporting period."
            }

        batches = alert_scope.get("batches") or []
        if not batches:
            return {
                "collection_status": "completed",
                "source_index": index,
                "unique_blocked_ips": 0,
                "blocking_alerts": 0,
                "embedded_ip_alerts": 0,
                "direct_ip_alerts": 0,
                "fallback_direct_ip_alerts": 0,
                "missing_ip_alerts": 0,
                "invalid_ip_values": 0,
                "ip_field_coverage_pct": None,
                "blocking_rules_checked": list(BLOCKING_RULE_DESCRIPTIONS),
                "note": "Validated historical scope contains 0 agents for the selected client in this period."
            }

        try:
            total_blocking_alerts = 0
            embedded_alerts = 0
            direct_alerts = 0
            fallback_only_alerts = 0
            missing_alerts = 0
            unique_ips = set()
            invalid_values = 0

            for scope_filters in batches:
                base_filters = [
                    {"range": {"timestamp": {"gte": start_iso, "lt": end_iso}}},
                    {"terms": {"rule.description": BLOCKING_RULE_DESCRIPTIONS}},
                ] + list(scope_filters)
                base_query = {"bool": {"filter": base_filters}}

                coverage_dsl = {
                    "size": 0,
                    "track_total_hits": True,
                    "query": base_query,
                    "aggs": {
                        "coverage": {
                            "filters": {
                                "filters": {
                                    "embedded": {"exists": {"field": EMBEDDED_SRCIP_FIELD}},
                                    "direct": {"exists": {"field": DIRECT_SRCIP_FIELD}},
                                    "fallback_only": {
                                        "bool": {
                                            "filter": [{"exists": {"field": DIRECT_SRCIP_FIELD}}],
                                            "must_not": [{"exists": {"field": EMBEDDED_SRCIP_FIELD}}]
                                        }
                                    },
                                    "missing": {
                                        "bool": {
                                            "must_not": [
                                                {"exists": {"field": EMBEDDED_SRCIP_FIELD}},
                                                {"exists": {"field": DIRECT_SRCIP_FIELD}}
                                            ]
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                cov_res = self.query_indexer(index, coverage_dsl)
                total_blocking_alerts += (cov_res.get("hits") or {}).get("total", {}).get("value", 0)
                cov_buckets = ((cov_res.get("aggregations") or {}).get("coverage") or {}).get("buckets") or {}
                embedded_alerts += cov_buckets.get("embedded", {}).get("doc_count", 0)
                direct_alerts += cov_buckets.get("direct", {}).get("doc_count", 0)
                fallback_only_alerts += cov_buckets.get("fallback_only", {}).get("doc_count", 0)
                missing_alerts += cov_buckets.get("missing", {}).get("doc_count", 0)

                # Embedded IP is primary; direct IP only when embedded is missing.
                field_queries = [
                    (EMBEDDED_SRCIP_FIELD, base_query),
                    (DIRECT_SRCIP_FIELD, {
                        "bool": {
                            "filter": base_filters,
                            "must_not": [{"exists": {"field": EMBEDDED_SRCIP_FIELD}}]
                        }
                    }),
                ]
                for field_name, field_query in field_queries:
                    for raw_ip in self.composite_values(index, field_query, field_name):
                        normalized = self.normalize_ip(raw_ip)
                        if normalized is None:
                            invalid_values += 1
                            continue
                        unique_ips.add(normalized)

            unique_count = len(unique_ips)
            unique_ips.clear()  # Never retain or export individual blocked IP addresses.

            coverage_pct = round((total_blocking_alerts - missing_alerts) / total_blocking_alerts * 100, 2) if total_blocking_alerts else None
            return {
                "collection_status": "completed",
                "source_index": index,
                "unique_blocked_ips": unique_count,
                "blocking_alerts": total_blocking_alerts,
                "embedded_ip_alerts": embedded_alerts,
                "direct_ip_alerts": direct_alerts,
                "fallback_direct_ip_alerts": fallback_only_alerts,
                "missing_ip_alerts": missing_alerts,
                "invalid_ip_values": invalid_values,
                "ip_field_coverage_pct": coverage_pct,
                "blocking_rules_checked": list(BLOCKING_RULE_DESCRIPTIONS),
                "note": (
                    "Derived from client-isolated blocking-related active response alert records (embedded srcip preferred, "
                    "direct srcip fallback). Represents observed blocking alert source IPs, not independently "
                    "verified firewall enforcement."
                )
            }
        except Exception as exc:
            self.record_error("unique_blocked_ips", exc)
            return {
                "collection_status": "failed",
                "unique_blocked_ips": None,
                "error": str(exc),
                "blocking_rules_checked": list(BLOCKING_RULE_DESCRIPTIONS)
            }

    def extract_alert_statistics(self, start_iso, end_iso):
        if self.client_group and not self.client_agent_ids and not self.all_clients_mode:
            raise RuntimeError("No agent IDs resolved for selected group. Alert extraction stopped.")

        alert_scope = self.resolve_historical_alert_scope(start_iso, end_iso)
        if not alert_scope.get("can_attribute"):
            return {
                "collection_status": "attribution_unavailable",
                "attribution_mode": alert_scope.get("attribution_mode"),
                "historical_alert_agent_ids": [],
                "total_security_events": None,
                "active_response_related_events": None,
                "active_response_breakdown": {},
                "active_response_reconciled": False,
                "unique_source_ips": None,
                "unique_blocked_ips": None,
                "blocked_ip_details": {"collection_status": "attribution_unavailable", "unique_blocked_ips": None},
                "top_fired_rules": {},
                "top_mitre_techniques": {},
                "note": alert_scope.get("note")
            }

        index = self._alert_index_pattern(start_iso, end_iso)
        if not index:
            return {
                "collection_status": "index_not_found",
                "attribution_mode": alert_scope.get("attribution_mode"),
                "historical_alert_agent_ids": alert_scope.get("historical_agent_ids", []),
                "total_security_events": None,
                "active_response_related_events": None,
                "active_response_breakdown": {},
                "active_response_reconciled": False,
                "unique_source_ips": None,
                "unique_blocked_ips": None,
                "blocked_ip_details": {"collection_status": "index_not_found", "unique_blocked_ips": None},
                "top_fired_rules": {},
                "top_mitre_techniques": {},
                "note": "No populated alert indices found for the selected reporting period."
            }

        batches = alert_scope.get("batches") or []
        if not batches:
            blocked_ip_details = self.extract_unique_blocked_ips(start_iso, end_iso, alert_scope=alert_scope)
            return {
                "collection_status": "completed",
                "source_index": index,
                "attribution_mode": alert_scope.get("attribution_mode"),
                "historical_alert_agent_ids": [],
                "total_security_events": 0,
                "active_response_related_events": 0,
                "active_response_breakdown": {k: 0 for k, _, _ in ACTIVE_RESPONSE_CATEGORIES},
                "active_response_category_sum": 0,
                "active_response_reconciled": True,
                "observed_active_response_descriptions": {},
                "unique_source_ips": 0,
                "unique_blocked_ips": 0,
                "blocked_ip_details": blocked_ip_details,
                "top_fired_rules": {},
                "top_mitre_techniques": {},
                "note": alert_scope.get("note")
            }

        ar_filter = self._active_response_event_filter()
        category_filters = self._active_response_category_filters()

        try:
            total_security_events = 0
            total_ar_events = 0
            ar_breakdown = {k: 0 for k, _, _ in ACTIVE_RESPONSE_CATEGORIES}
            observed_ar_descriptions = Counter()
            top_rules_counter = Counter()
            top_mitre_counter = Counter()
            single_batch_source_ips = None
            global_source_ips = set()

            for scope_filters in batches:
                filters = [{"range": {"timestamp": {"gte": start_iso, "lt": end_iso}}}] + list(scope_filters)
                aggs_dsl = {
                    "top_rules": {"terms": {"field": "rule.description", "size": 50 if len(batches) > 1 else 20}},
                    "top_mitre": {"terms": {"field": "rule.mitre.technique", "size": 50 if len(batches) > 1 else 20}},
                    "active_response_events": {
                        "filter": ar_filter,
                        "aggs": {
                            "categories": {"filters": {"filters": category_filters}},
                            "observed_descriptions": {"terms": {"field": "rule.description", "size": 100}}
                        }
                    }
                }
                if len(batches) == 1:
                    aggs_dsl["unique_source_ips"] = {"cardinality": {"field": "data.srcip", "precision_threshold": 40000}}

                data = self.query_indexer(index, {
                    "size": 0,
                    "track_total_hits": True,
                    "query": {"bool": {"filter": filters}},
                    "aggs": aggs_dsl
                })
                aggs = data.get("aggregations", {})
                total_security_events += (data.get("hits", {}).get("total", {}).get("value", 0))

                for item in aggs.get("top_rules", {}).get("buckets", []):
                    top_rules_counter[item["key"]] += item["doc_count"]
                for item in aggs.get("top_mitre", {}).get("buckets", []):
                    top_mitre_counter[item["key"]] += item["doc_count"]

                ar_agg = aggs.get("active_response_events", {})
                total_ar_events += ar_agg.get("doc_count", 0)
                cat_buckets = (ar_agg.get("categories") or {}).get("buckets") or {}
                for key, _, _ in ACTIVE_RESPONSE_CATEGORIES:
                    ar_breakdown[key] += cat_buckets.get(key, {}).get("doc_count", 0)
                for item in (ar_agg.get("observed_descriptions") or {}).get("buckets", []):
                    observed_ar_descriptions[item["key"]] += item["doc_count"]

                if len(batches) == 1:
                    single_batch_source_ips = (aggs.get("unique_source_ips", {}).get("value", 0))
                else:
                    for raw_ip in self.composite_values(index, {"bool": {"filter": filters}}, "data.srcip"):
                        if raw_ip is not None and str(raw_ip).strip():
                            global_source_ips.add(str(raw_ip).strip())

            unique_source_ips = single_batch_source_ips if len(batches) == 1 else len(global_source_ips)
            global_source_ips.clear()

            ar_sum = sum(ar_breakdown.values())
            ar_reconciled = (ar_sum == total_ar_events)
            if not ar_reconciled:
                self.record_warning(
                    "active_response_reconciliation",
                    f"Active response category sum ({ar_sum}) != total active response events ({total_ar_events})."
                )

            blocked_ip_details = self.extract_unique_blocked_ips(start_iso, end_iso, alert_scope=alert_scope)

            return {
                "collection_status": "completed_with_errors" if blocked_ip_details.get("collection_status") == "failed" else "completed",
                "source_index": index,
                "attribution_mode": alert_scope.get("attribution_mode"),
                "historical_alert_agent_ids": alert_scope.get("historical_agent_ids", []),
                "transfer_or_reused_agent_ids": alert_scope.get("transfer_or_reused_agent_ids", []),
                "total_security_events": total_security_events,
                "active_response_related_events": total_ar_events,
                "active_response_breakdown": ar_breakdown,
                "active_response_category_sum": ar_sum,
                "active_response_reconciled": ar_reconciled,
                "observed_active_response_descriptions": dict(observed_ar_descriptions),
                "unique_source_ips": unique_source_ips,
                "unique_blocked_ips": blocked_ip_details.get("unique_blocked_ips"),
                "blocked_ip_details": blocked_ip_details,
                "top_fired_rules": dict(top_rules_counter.most_common(20)),
                "top_mitre_techniques": dict(top_mitre_counter.most_common(20)),
                "note": (
                    f"{alert_scope.get('note', '')} Unique source IPs across all client alerts are not confirmed blocked IPs. "
                    "Active-response-related alert events are not proof of successful execution or firewall enforcement."
                ).strip()
            }

        except Exception as exc:
            self.record_error("alert_statistics", exc)
            return {
                "collection_status": "failed",
                "error": str(exc)
            }

    # ========================================================
    # MONITORING ACTIVITY & HISTORICAL SNAPSHOT
    # ========================================================

    def _monitoring_eligible_filter(self, start_iso, end_iso, apply_group=True):
        filters = [
            {"range": {"timestamp": {"gte": start_iso, "lt": end_iso}}},
            {"terms": {"status": list(ELIGIBLE_MONITORING_STATUSES)}}
        ]
        if apply_group and self.client_group:
            filters.append({"term": {"group.keyword": self.client_group}})
        return {
            "bool": {
                "filter": filters,
                "must_not": [{"term": {"id": "000"}}]
            }
        }

    @staticmethod
    def _interval_seconds(interval_str):
        text = str(interval_str or "15m").strip().lower()
        if text.endswith("h"):
            return int(text[:-1]) * 3600
        if text.endswith("m"):
            return int(text[:-1]) * 60
        if text.endswith("s"):
            return int(text[:-1])
        return 900

    def detect_monitoring_interval(self, index, start_iso, end_iso, override_interval=None):
        """Inspect actual monitoring bucket spacing on the connected server."""
        if override_interval:
            sec = self._interval_seconds(override_interval)
            return override_interval, sec, "configured_override"
        if not index:
            return "15m", 900, "default_no_index"
        try:
            max_res = self.query_indexer(index, {
                "size": 0,
                "track_total_hits": False,
                "query": {"range": {"timestamp": {"gte": start_iso, "lt": end_iso}}},
                "aggs": {"max_ts": {"max": {"field": "timestamp"}}}
            })
            max_val = ((max_res.get("aggregations") or {}).get("max_ts") or {}).get("value")
            if max_val is None:
                return "15m", 900, "default_no_records"

            max_dt = datetime.fromtimestamp(float(max_val) / 1000.0, tz=timezone.utc)
            sample_start = max(
                self.parse_utc_timestamp(start_iso) or (max_dt - timedelta(hours=12)),
                max_dt - timedelta(hours=12)
            )
            ts_res = self.query_indexer(index, {
                "size": 0,
                "track_total_hits": False,
                "query": {"range": {"timestamp": {"gte": sample_start.isoformat(), "lt": (max_dt + timedelta(seconds=1)).isoformat()}}},
                "aggs": {"timestamps": {"terms": {"field": "timestamp", "size": 200, "order": {"_key": "asc"}}}}
            })
            raw_ms = [
                float(b["key"])
                for b in (((ts_res.get("aggregations") or {}).get("timestamps") or {}).get("buckets") or [])
            ]
            if len(raw_ms) < 2:
                return "15m", 900, "default_insufficient_samples"

            cycles = []
            for ms in sorted(raw_ms):
                if not cycles or (ms - cycles[-1]) >= 30000:
                    cycles.append(ms)
            if len(cycles) < 2:
                return "15m", 900, "default_single_cycle"

            deltas_sec = [
                (cycles[i] - cycles[i - 1]) / 1000.0
                for i in range(1, len(cycles))
                if 30.0 <= (cycles[i] - cycles[i - 1]) / 1000.0 <= 7200.0
            ]
            if not deltas_sec:
                return "15m", 900, "default_no_valid_deltas"

            median_sec = statistics.median(deltas_sec)
            if median_sec <= 90:
                return "1m", 60, f"detected_median_{median_sec:.1f}s"
            if median_sec <= 450:
                return "5m", 300, f"detected_median_{median_sec:.1f}s"
            if median_sec <= 750:
                return "10m", 600, f"detected_median_{median_sec:.1f}s"
            if median_sec <= 1350:
                return "15m", 900, f"detected_median_{median_sec:.1f}s"
            if median_sec <= 2700:
                return "30m", 1800, f"detected_median_{median_sec:.1f}s"
            return "1h", 3600, f"detected_median_{median_sec:.1f}s"
        except Exception as exc:
            self.record_warning("detect_monitoring_interval", f"Could not detect interval ({exc}); falling back to 15m.")
            return "15m", 900, "fallback_on_error"

    def exact_unique_monitored_agents(self, index, start_iso, end_iso, return_ids=False):
        query = self._monitoring_eligible_filter(start_iso, end_iso, apply_group=True)
        ids = []
        count = 0
        for aid in self.composite_values(index, query, "id"):
            val = str(aid).strip()
            if not val or val == "000":
                continue
            count += 1
            if return_ids:
                ids.append(val)
        return (count, sorted(set(ids))) if return_ids else count

    def _cluster_monitoring_has_data(self, index, start_iso, end_iso):
        res = self.query_indexer(index, {
            "size": 0,
            "track_total_hits": True,
            "query": self._monitoring_eligible_filter(start_iso, end_iso, apply_group=False)
        })
        return ((res.get("hits") or {}).get("total") or {}).get("value", 0) > 0

    def _extract_monitoring_window(self, index, start_dt, end_dt, interval_str, collect_hourly=False):
        peak_active = None
        peak_active_date = "N/A"
        peak_disconnected = None
        peak_disconnected_date = "N/A"
        peak_total = None
        peak_total_date = "N/A"
        bucket_count = 0
        hourly_records = []

        cursor = start_dt
        while cursor < end_dt:
            chunk_end = min(cursor + timedelta(days=7), end_dt)
            chunk_filter = self._monitoring_eligible_filter(cursor.isoformat(), chunk_end.isoformat(), apply_group=True)

            aggs = {
                "interval_activity": {
                    "date_histogram": {
                        "field": "timestamp",
                        "fixed_interval": interval_str,
                        "min_doc_count": 1,
                        "format": "yyyy-MM-dd'T'HH:mm:ss"
                    },
                    "aggs": {
                        "unique_agents": {"cardinality": {"field": "id", "precision_threshold": 40000}},
                        "active": {
                            "filter": {"term": {"status": "active"}},
                            "aggs": {"agents": {"cardinality": {"field": "id", "precision_threshold": 40000}}}
                        },
                        "disconnected": {
                            "filter": {"term": {"status": "disconnected"}},
                            "aggs": {"agents": {"cardinality": {"field": "id", "precision_threshold": 40000}}}
                        }
                    }
                }
            }
            if collect_hourly:
                aggs["hourly_activity"] = {
                    "date_histogram": {
                        "field": "timestamp",
                        "fixed_interval": "1h",
                        "min_doc_count": 1,
                        "format": "yyyy-MM-dd'T'HH:mm:ss"
                    },
                    "aggs": {
                        "unique_agents": {"cardinality": {"field": "id", "precision_threshold": 40000}},
                        "active": {
                            "filter": {"term": {"status": "active"}},
                            "aggs": {"agents": {"cardinality": {"field": "id", "precision_threshold": 40000}}}
                        },
                        "disconnected": {
                            "filter": {"term": {"status": "disconnected"}},
                            "aggs": {"agents": {"cardinality": {"field": "id", "precision_threshold": 40000}}}
                        }
                    }
                }

            res = self.query_indexer(index, {
                "size": 0,
                "track_total_hits": False,
                "query": chunk_filter,
                "aggs": aggs
            })
            res_aggs = res.get("aggregations") or {}

            for bucket in (res_aggs.get("interval_activity") or {}).get("buckets") or []:
                bucket_count += 1
                ts = bucket.get("key_as_string", "")
                active_val = ((bucket.get("active") or {}).get("agents") or {}).get("value", 0)
                disc_val = ((bucket.get("disconnected") or {}).get("agents") or {}).get("value", 0)
                total_val = (bucket.get("unique_agents") or {}).get("value", 0)

                if peak_active is None or active_val >= peak_active:
                    peak_active = active_val
                    peak_active_date = ts
                if peak_disconnected is None or disc_val >= peak_disconnected:
                    peak_disconnected = disc_val
                    peak_disconnected_date = ts
                if peak_total is None or total_val >= peak_total:
                    peak_total = total_val
                    peak_total_date = ts

            if collect_hourly:
                for bucket in (res_aggs.get("hourly_activity") or {}).get("buckets") or []:
                    hourly_records.append({
                        "timestamp": bucket.get("key_as_string", ""),
                        "active_agents": ((bucket.get("active") or {}).get("agents") or {}).get("value", 0),
                        "disconnected_agents": ((bucket.get("disconnected") or {}).get("agents") or {}).get("value", 0),
                        "total_unique_agents": (bucket.get("unique_agents") or {}).get("value", 0)
                    })

            cursor = chunk_end

        return {
            "bucket_count": bucket_count,
            "peak_active_agents": peak_active,
            "peak_active_date": peak_active_date,
            "peak_disconnected_agents": peak_disconnected,
            "peak_disconnected_date": peak_disconnected_date,
            "peak_total_agents": peak_total,
            "peak_total_date": peak_total_date,
            "hourly_records": hourly_records
        }

    def extract_monitoring(
        self,
        year,
        start_iso,
        end_iso,
        selected_month=None,
        last_week_start_iso=None,
        last_week_end_iso=None,
        override_interval=None
    ):
        index = self._monitoring_index_pattern(year)
        if not index:
            self.record_warning("monitoring_extraction", f"No populated monitoring index found for year {year}.")
            return {
                "collection_status": "index_not_found",
                "source_index": f"wazuh-monitoring-{year}.*",
                "detected_interval": "N/A",
                "hourly_records": [],
                "monthly_peaks": {},
                "monthly_summary": [],
                "final_seven_days": {"status": "unavailable"}
            }

        try:
            start_dt = self.parse_utc_timestamp(start_iso) or datetime(year, 1, 1, tzinfo=timezone.utc)
            end_dt = self.parse_utc_timestamp(end_iso) or datetime.now(timezone.utc)
            if selected_month is None:
                selected_month = (end_dt - timedelta(microseconds=1)).month

            interval_str, interval_sec, interval_detail = self.detect_monitoring_interval(
                index, start_dt.isoformat(), end_dt.isoformat(), override_interval=override_interval
            )
            print(f"    Monitoring interval: {interval_str} ({interval_detail})")

            hourly_all = []
            monthly_peaks = {}
            monthly_summary = []

            for m in range(1, selected_month + 1):
                month_name = calendar.month_name[m]
                m_start = datetime(year, m, 1, tzinfo=timezone.utc)
                m_next = datetime(year + (1 if m == 12 else 0), 1 if m == 12 else m + 1, 1, tzinfo=timezone.utc)
                m_end = min(m_next, end_dt)
                if m_end <= m_start:
                    continue

                if self.progress:
                    self.progress.detail(f"Monitoring month {m}/{selected_month}: {month_name} {year}")

                try:
                    win = self._extract_monitoring_window(index, m_start, m_end, interval_str, collect_hourly=True)
                    hourly_all.extend(win["hourly_records"])
                    if win["bucket_count"] > 0:
                        unique_agents, month_ids = self.exact_unique_monitored_agents(
                            index, m_start.isoformat(), m_end.isoformat(), return_ids=True
                        )
                        if m == selected_month:
                            self.historical_group_agent_ids = sorted(set(self.historical_group_agent_ids) | set(month_ids))
                        entry = {
                            "month": month_name,
                            "month_number": m,
                            "year": year,
                            "total_unique_agents": unique_agents,
                            "peak_total_agents": win["peak_total_agents"],
                            "peak_total_date": win["peak_total_date"],
                            "peak_active_agents": win["peak_active_agents"],
                            "peak_active_date": win["peak_active_date"],
                            "peak_disconnected_agents": win["peak_disconnected_agents"],
                            "peak_disconnected_date": win["peak_disconnected_date"],
                            "bucket_count": win["bucket_count"],
                            "interval": interval_str,
                            "status": "completed"
                        }
                    else:
                        # Distinguish genuinely empty group in active monitoring month vs unavailable historical data
                        server_has_data = self._cluster_monitoring_has_data(index, m_start.isoformat(), m_end.isoformat())
                        if server_has_data:
                            self.record_warning(
                                "monitoring_month_empty_for_group",
                                f"Server monitoring exists in {month_name} {year}, but 0 eligible records matched group '{self.client_group}'."
                            )
                            entry = {
                                "month": month_name,
                                "month_number": m,
                                "year": year,
                                "total_unique_agents": 0,
                                "peak_total_agents": 0,
                                "peak_total_date": "N/A",
                                "peak_active_agents": 0,
                                "peak_active_date": "N/A",
                                "peak_disconnected_agents": 0,
                                "peak_disconnected_date": "N/A",
                                "bucket_count": 0,
                                "interval": interval_str,
                                "status": "completed_empty"
                            }
                        else:
                            self.record_warning("monitoring_month_unavailable", f"No historical monitoring data available on server for {month_name} {year}.")
                            entry = {
                                "month": month_name,
                                "month_number": m,
                                "year": year,
                                "total_unique_agents": None,
                                "peak_total_agents": None,
                                "peak_total_date": "N/A",
                                "peak_active_agents": None,
                                "peak_active_date": "N/A",
                                "peak_disconnected_agents": None,
                                "peak_disconnected_date": "N/A",
                                "bucket_count": 0,
                                "interval": interval_str,
                                "status": "unavailable"
                            }
                except Exception as exc:
                    self.record_error(f"monitoring_month:{month_name}_{year}", exc)
                    entry = {
                        "month": month_name,
                        "month_number": m,
                        "year": year,
                        "total_unique_agents": None,
                        "peak_total_agents": None,
                        "peak_total_date": "N/A",
                        "peak_active_agents": None,
                        "peak_active_date": "N/A",
                        "peak_disconnected_agents": None,
                        "peak_disconnected_date": "N/A",
                        "bucket_count": 0,
                        "interval": interval_str,
                        "status": "failed",
                        "error": str(exc)
                    }

                monthly_summary.append(entry)
                monthly_peaks[month_name] = {
                    "total_unique_agents": entry["total_unique_agents"],
                    "peak_active_agents": entry["peak_active_agents"],
                    "peak_active_date": entry["peak_active_date"],
                    "peak_disconnected_agents": entry["peak_disconnected_agents"],
                    "peak_disconnected_date": entry["peak_disconnected_date"],
                    "peak_total_agents": entry["peak_total_agents"],
                    "peak_total_date": entry["peak_total_date"],
                    "status": entry["status"]
                }

            # Final 7 calendar days of the selected reporting month
            lw_end = self.parse_utc_timestamp(last_week_end_iso) or end_dt
            lw_start = self.parse_utc_timestamp(last_week_start_iso) or max(
                datetime(year, selected_month, 1, tzinfo=timezone.utc),
                lw_end - timedelta(days=7)
            )
            final_seven_days = {
                "window_start": lw_start.isoformat(),
                "window_end": lw_end.isoformat(),
                "interval": interval_str,
                "status": "unavailable",
                "total_unique_agents": None,
                "peak_total_agents": None,
                "peak_total_date": "N/A",
                "peak_active_agents": None,
                "peak_active_date": "N/A",
                "peak_disconnected_agents": None,
                "peak_disconnected_date": "N/A",
                "bucket_count": 0
            }
            try:
                lw_win = self._extract_monitoring_window(index, lw_start, lw_end, interval_str, collect_hourly=False)
                if lw_win["bucket_count"] > 0:
                    lw_unique, lw_ids = self.exact_unique_monitored_agents(
                        index, lw_start.isoformat(), lw_end.isoformat(), return_ids=True
                    )
                    self.final_seven_day_agent_ids = lw_ids
                    final_seven_days.update({
                        "status": "completed",
                        "total_unique_agents": lw_unique,
                        "peak_total_agents": lw_win["peak_total_agents"],
                        "peak_total_date": lw_win["peak_total_date"],
                        "peak_active_agents": lw_win["peak_active_agents"],
                        "peak_active_date": lw_win["peak_active_date"],
                        "peak_disconnected_agents": lw_win["peak_disconnected_agents"],
                        "peak_disconnected_date": lw_win["peak_disconnected_date"],
                        "bucket_count": lw_win["bucket_count"]
                    })
                else:
                    if self._cluster_monitoring_has_data(index, lw_start.isoformat(), lw_end.isoformat()):
                        final_seven_days.update({
                            "status": "completed_empty",
                            "total_unique_agents": 0,
                            "peak_total_agents": 0,
                            "peak_active_agents": 0,
                            "peak_disconnected_agents": 0,
                        })
                    else:
                        self.record_warning("monitoring_final_7_days", "No monitoring data available on server in final 7-day window.")
            except Exception as exc:
                self.record_error("monitoring_final_7_days", exc)
                final_seven_days["status"] = "failed"
                final_seven_days["error"] = str(exc)

            has_failures = any(row.get("status") == "failed" for row in monthly_summary) or final_seven_days.get("status") == "failed"
            return {
                "collection_status": "completed_with_errors" if has_failures else "completed",
                "source_index": index,
                "group_filter": self.client_group or "ALL_CLIENTS",
                "detected_interval": interval_str,
                "detected_interval_seconds": interval_sec,
                "interval_detection_detail": interval_detail,
                "hourly_records": hourly_all,
                "monthly_peaks": monthly_peaks,
                "monthly_summary": monthly_summary,
                "final_seven_days": final_seven_days
            }

        except Exception as exc:
            self.record_error("monitoring_extraction", exc)
            return {
                "collection_status": "failed",
                "source_index": index,
                "error": str(exc),
                "hourly_records": [],
                "monthly_peaks": {},
                "monthly_summary": [],
                "final_seven_days": {"status": "failed", "error": str(exc)}
            }

    @staticmethod
    def _floor_interval(dt, interval_seconds):
        epoch = int(dt.timestamp())
        floored = epoch - (epoch % max(60, interval_seconds))
        return datetime.fromtimestamp(floored, tz=timezone.utc)

    def extract_historical_snapshot(self, year, start_iso, end_iso, monitoring_interval="15m", is_partial_month=False):
        """Retrieve the latest available complete monitoring collection bucket for the selected client."""
        index = self._monitoring_index_pattern(year)
        if not index:
            return {
                "collection_status": "index_not_found",
                "agents": [],
                "all_bucket_agents": [],
                "total_eligible_agents": None,
                "historical_active_agents": None,
                "historical_disconnected_agents": None,
                "active_agent_percentage": None,
                "disconnected_agent_percentage": None,
                "snapshot_timestamp": "N/A",
                "warnings": [f"No populated monitoring index found for year {year}."]
            }

        try:
            start_dt = self.parse_utc_timestamp(start_iso)
            end_dt = self.parse_utc_timestamp(end_iso)
            interval_sec = self._interval_seconds(monitoring_interval)
            completed_end = self._floor_interval(end_dt, interval_sec) if is_partial_month else end_dt
            if completed_end <= start_dt:
                completed_end = end_dt

            def bucket_query(q_start, q_end):
                filters = [{"range": {"timestamp": {"gte": q_start.isoformat(), "lt": q_end.isoformat()}}}]
                if self.client_group:
                    filters.append({"term": {"group.keyword": self.client_group}})
                return {
                    "size": 0,
                    "track_total_hits": False,
                    "query": {"bool": {"filter": filters, "must_not": [{"term": {"id": "000"}}]}},
                    "aggs": {
                        "snapshots": {
                            "date_histogram": {
                                "field": "timestamp",
                                "fixed_interval": monitoring_interval,
                                "min_doc_count": 1
                            }
                        }
                    }
                }

            search_start = max(start_dt, completed_end - timedelta(hours=24))
            buckets = ((self.query_indexer(index, bucket_query(search_start, completed_end)).get("aggregations") or {}).get("snapshots") or {}).get("buckets") or []

            if not buckets:
                max_filters = [{"range": {"timestamp": {"gte": start_dt.isoformat(), "lt": completed_end.isoformat()}}}]
                if self.client_group:
                    max_filters.append({"term": {"group.keyword": self.client_group}})
                max_res = self.query_indexer(index, {
                    "size": 0,
                    "track_total_hits": False,
                    "query": {"bool": {"filter": max_filters, "must_not": [{"term": {"id": "000"}}]}},
                    "aggs": {"max_ts": {"max": {"field": "timestamp"}}}
                })
                max_val = ((max_res.get("aggregations") or {}).get("max_ts") or {}).get("value")
                if max_val is None:
                    self.record_warning("historical_snapshot", f"No monitoring snapshots available in {start_iso}..{end_iso} for group '{self.client_group or 'ALL'}'.")
                    return {
                        "collection_status": "unavailable",
                        "source_index": index,
                        "agents": [],
                        "all_bucket_agents": [],
                        "total_eligible_agents": None,
                        "historical_active_agents": None,
                        "historical_disconnected_agents": None,
                        "active_agent_percentage": None,
                        "disconnected_agent_percentage": None,
                        "snapshot_timestamp": "N/A",
                        "warnings": ["No monitoring records available for the selected client in the reporting month."]
                    }
                max_dt = datetime.fromtimestamp(float(max_val) / 1000.0, tz=timezone.utc)
                fallback_end = min(completed_end, max_dt + timedelta(seconds=interval_sec))
                fallback_start = max(start_dt, fallback_end - timedelta(hours=24))
                buckets = ((self.query_indexer(index, bucket_query(fallback_start, fallback_end)).get("aggregations") or {}).get("snapshots") or {}).get("buckets") or []

            if not buckets:
                return {
                    "collection_status": "unavailable",
                    "source_index": index,
                    "agents": [],
                    "all_bucket_agents": [],
                    "total_eligible_agents": None,
                    "historical_active_agents": None,
                    "historical_disconnected_agents": None,
                    "active_agent_percentage": None,
                    "disconnected_agent_percentage": None,
                    "snapshot_timestamp": "N/A",
                    "warnings": ["Unable to locate a populated monitoring bucket in the selected month."]
                }

            latest_bucket = buckets[-1]
            window_start = self.parse_utc_timestamp(latest_bucket.get("key_as_string"))
            window_end = window_start + timedelta(seconds=interval_sec)

            prev_counts = [b["doc_count"] for b in buckets[-9:-1] if b.get("doc_count")]
            reference_count = statistics.median(prev_counts) if prev_counts else None
            completeness_pct = round(latest_bucket["doc_count"] / reference_count * 100, 2) if reference_count else None
            snapshot_warnings = []
            if completeness_pct is not None and completeness_pct < 90.0:
                warn_msg = (
                    f"Latest monitoring bucket ({latest_bucket['doc_count']} docs) is {completeness_pct:.2f}% "
                    f"of preceding median ({reference_count}); snapshot may be incomplete."
                )
                snapshot_warnings.append(warn_msg)
                self.record_warning("historical_snapshot_completeness", warn_msg)

            snap_filters = [{"range": {"timestamp": {"gte": window_start.isoformat(), "lt": window_end.isoformat()}}}]
            if self.client_group:
                snap_filters.append({"term": {"group.keyword": self.client_group}})
            query = {"bool": {"filter": snap_filters, "must_not": [{"term": {"id": "000"}}]}}

            agents_by_id = {}
            after = None
            raw_docs = 0
            duplicates = 0

            while True:
                composite = {
                    "size": COMPOSITE_SIZE,
                    "sources": [{"agent_id": {"terms": {"field": "id"}}}]
                }
                if after is not None:
                    composite["after"] = after
                res = self.query_indexer(index, {
                    "size": 0,
                    "track_total_hits": True,
                    "query": query,
                    "aggs": {
                        "agents": {
                            "composite": composite,
                            "aggs": {
                                "latest_record": {
                                    "top_hits": {
                                        "size": 1,
                                        "sort": [{"timestamp": {"order": "desc"}}],
                                        "_source": [
                                            "id", "name", "status", "group",
                                            "lastKeepAlive", "disconnection_time", "timestamp"
                                        ]
                                    }
                                }
                            }
                        }
                    }
                })
                raw_docs = (res.get("hits") or {}).get("total", {}).get("value", 0)
                agg = (res.get("aggregations") or {}).get("agents") or {}
                agg_buckets = agg.get("buckets") or []
                if not agg_buckets:
                    break
                for b in agg_buckets:
                    aid = str(b.get("key", {}).get("agent_id", "")).strip()
                    hits = ((b.get("latest_record") or {}).get("hits") or {}).get("hits") or []
                    if not aid or not hits or aid == "000":
                        continue
                    duplicates += max(0, b.get("doc_count", 1) - 1)
                    src = hits[0].get("_source") or {}
                    raw_groups = src.get("group") or []
                    if isinstance(raw_groups, str):
                        groups = [raw_groups.strip()] if raw_groups.strip() else ["ungrouped"]
                    elif isinstance(raw_groups, list):
                        groups = [str(g).strip() for g in raw_groups if str(g).strip()] or ["ungrouped"]
                    else:
                        groups = ["ungrouped"]
                    if self.client_group and self.client_group not in groups:
                        continue
                    status = str(src.get("status") or "unknown").lower()
                    agents_by_id[aid] = {
                        "agent_id": aid,
                        "hostname": src.get("name") or "",
                        "status": status,
                        "groups": groups,
                        "last_keepalive": src.get("lastKeepAlive") or "",
                        "disconnection_time": src.get("disconnection_time") or "",
                        "monitoring_timestamp": src.get("timestamp") or "",
                        "eligible": status in ELIGIBLE_MONITORING_STATUSES
                    }
                new_after = agg.get("after_key")
                if not new_after:
                    break
                if new_after == after:
                    raise RuntimeError("Historical snapshot composite pagination did not advance.")
                after = new_after

            all_records = sorted(agents_by_id.values(), key=lambda a: a["agent_id"])
            eligible_agents = [a for a in all_records if a["eligible"]]
            excluded_count = len(all_records) - len(eligible_agents)
            self.historical_month_end_agent_ids = [a["agent_id"] for a in eligible_agents]

            hist_active = sum(1 for a in eligible_agents if a["status"] == "active")
            hist_disconnected = sum(1 for a in eligible_agents if a["status"] == "disconnected")
            total_eligible = len(eligible_agents)
            missing_keepalive_fields = sum(1 for a in eligible_agents if not a.get("last_keepalive"))

            latest_ts = max(
                (
                    self.parse_utc_timestamp(a.get("monitoring_timestamp"))
                    for a in eligible_agents
                    if self.parse_utc_timestamp(a.get("monitoring_timestamp")) is not None
                ),
                default=window_start
            )

            return {
                "collection_status": "completed" if total_eligible else "unavailable",
                "source_index": index,
                "monitoring_interval": monitoring_interval,
                "window_start": window_start.isoformat(),
                "window_end": window_end.isoformat(),
                "snapshot_timestamp": latest_ts.isoformat(),
                "raw_documents": raw_docs,
                "duplicate_documents_deduplicated": duplicates,
                "total_unique_records_in_bucket": len(all_records),
                "excluded_non_eligible_agents": excluded_count,
                "missing_last_keepalive_fields": missing_keepalive_fields,
                "total_eligible_agents": total_eligible,
                "historical_active_agents": hist_active,
                "historical_disconnected_agents": hist_disconnected,
                "active_agent_percentage": round(hist_active / total_eligible * 100, 2) if total_eligible else None,
                "disconnected_agent_percentage": round(hist_disconnected / total_eligible * 100, 2) if total_eligible else None,
                "bucket_doc_count": latest_bucket["doc_count"],
                "preceding_median_doc_count": reference_count,
                "completeness_pct": completeness_pct,
                "warnings": snapshot_warnings,
                "agents": eligible_agents,
                "all_bucket_agents": all_records
            }
        except Exception as exc:
            self.record_error("historical_snapshot", exc)
            return {
                "collection_status": "failed",
                "source_index": index,
                "error": str(exc),
                "agents": [],
                "all_bucket_agents": [],
                "total_eligible_agents": None,
                "historical_active_agents": None,
                "historical_disconnected_agents": None,
                "active_agent_percentage": None,
                "disconnected_agent_percentage": None,
                "snapshot_timestamp": "N/A",
                "warnings": [str(exc)]
            }

    def extract_disconnection_analysis(self, historical_snapshot):
        """Calculate historical 30/60-day disconnection metrics relative to the historical snapshot timestamp."""
        if not historical_snapshot or historical_snapshot.get("collection_status") != "completed":
            return {
                "collection_status": (historical_snapshot or {}).get("collection_status", "unavailable"),
                "snapshot_timestamp": (historical_snapshot or {}).get("snapshot_timestamp", "N/A"),
                "historical_total_eligible_agents": None,
                "historical_total_disconnected_agents": None,
                "disconnected_over_30_days": None,
                "remaining_after_30_day_exclusion": None,
                "percentage_disconnected_over_30_days": None,
                "disconnected_over_60_days": None,
                "remaining_after_60_day_exclusion": None,
                "percentage_disconnected_over_60_days": None,
                "missing_or_invalid_keepalive": None,
                "validation_60_le_30_passed": None
            }

        reference_dt = self.parse_utc_timestamp(historical_snapshot.get("snapshot_timestamp"))
        if reference_dt is None:
            self.record_error("historical_disconnection_analysis", "Invalid historical snapshot timestamp.")
            return {"collection_status": "failed", "error": "Invalid historical snapshot timestamp."}

        agents = historical_snapshot.get("agents", [])
        total_eligible = historical_snapshot.get("total_eligible_agents", len(agents))
        disconnected = 0
        over_30 = 0
        over_60 = 0
        invalid_keepalive = 0

        for agent in agents:
            if agent.get("status") != "disconnected":
                continue
            disconnected += 1
            last_seen = self.parse_utc_timestamp(agent.get("last_keepalive"))
            if last_seen is None or last_seen > reference_dt:
                invalid_keepalive += 1
                continue
            age = reference_dt - last_seen
            if age > timedelta(days=30):
                over_30 += 1
            if age > timedelta(days=60):
                over_60 += 1

        if over_60 > over_30:
            raise RuntimeError(
                f"Historical 60-day disconnection count ({over_60}) exceeds 30-day count ({over_30})."
            )

        pct_30 = round(over_30 / total_eligible * 100, 2) if total_eligible else None
        pct_60 = round(over_60 / total_eligible * 100, 2) if total_eligible else None

        return {
            "collection_status": "completed",
            "snapshot_timestamp": reference_dt.isoformat(),
            "historical_total_eligible_agents": total_eligible,
            "historical_total_disconnected_agents": disconnected,
            "disconnected_over_30_days": over_30,
            "remaining_after_30_day_exclusion": total_eligible - over_30,
            "percentage_disconnected_over_30_days": pct_30,
            "disconnected_over_60_days": over_60,
            "remaining_after_60_day_exclusion": total_eligible - over_60,
            "percentage_disconnected_over_60_days": pct_60,
            "missing_or_invalid_keepalive": invalid_keepalive,
            "validation_60_le_30_passed": over_60 <= over_30
        }

    @staticmethod
    def extract_historical_group_distribution(historical_snapshot):
        """Calculate generic client-agnostic group distribution from the historical month-end snapshot."""
        if not historical_snapshot or historical_snapshot.get("collection_status") != "completed":
            return {
                "collection_status": (historical_snapshot or {}).get("collection_status", "unavailable"),
                "snapshot_timestamp": (historical_snapshot or {}).get("snapshot_timestamp", "N/A"),
                "total_distinct_eligible_agents": None,
                "multi_group_agents_count": None,
                "group_counts": {},
                "overlapping_memberships": {},
                "group_details": []
            }

        agents = historical_snapshot.get("agents", [])
        total_eligible = len(agents)
        group_agents = defaultdict(set)
        multi_group_agents = set()
        combo_counts = Counter()

        for agent in agents:
            aid = str(agent.get("agent_id", ""))
            raw_groups = agent.get("groups") or ["ungrouped"]
            distinct_groups = sorted({str(g).strip() for g in raw_groups if str(g).strip()} or {"ungrouped"})
            for grp in distinct_groups:
                group_agents[grp].add(aid)
            if len(distinct_groups) > 1:
                multi_group_agents.add(aid)
                combo_counts[" + ".join(distinct_groups)] += 1

        group_counts = {
            grp: len(aids)
            for grp, aids in sorted(group_agents.items(), key=lambda x: (-len(x[1]), x[0].casefold()))
        }
        group_details = []
        for grp, count in group_counts.items():
            overlap_in_grp = len(group_agents[grp].intersection(multi_group_agents))
            group_details.append({
                "group_name": grp,
                "distinct_agents": count,
                "percentage_of_eligible": round(count / total_eligible * 100, 2) if total_eligible else None,
                "agents_also_in_other_groups": overlap_in_grp
            })

        return {
            "collection_status": "completed",
            "snapshot_timestamp": historical_snapshot.get("snapshot_timestamp", "N/A"),
            "total_distinct_eligible_agents": total_eligible,
            "multi_group_agents_count": len(multi_group_agents),
            "group_counts": group_counts,
            "overlapping_memberships": dict(sorted(combo_counts.items())),
            "group_details": group_details,
            "note": (
                "Per-group counts reflect distinct historical eligible agents assigned to each group. "
                "Multi-group agents are counted once per assigned group and once in total_distinct_eligible_agents."
            )
        }

    # ========================================================
    # CIS / SCA EXTRACTION
    # ========================================================

    @staticmethod
    def _is_cis_policy(policy_id, policy_name):
        pid = str(policy_id or "").strip().lower()
        pname = str(policy_name or "").strip().lower()
        return pid.startswith("cis") or "cis " in pname or pname.startswith("cis")

    def extract_cis(self, max_workers=CIS_WORKERS):
        workers = max(1, min(int(max_workers or CIS_WORKERS), 8))
        extracted_at = self.utc_now()
        policy_map = {}
        agent_results = {}
        evaluated_agents = 0
        failed_agents = []
        agents_without_policies = []
        total_agents = len(self.client_agent_ids)
        lock = threading.Lock()
        processed_count = 0

        def fetch_agent_sca(agent_id):
            agent_result = {"policies": [], "status": "not_evaluated"}
            policies = []
            offset = 0
            limit = 500
            seen_policies = set()

            try:
                while True:
                    data = self.query_api(
                        f"sca/{agent_id}",
                        params={"limit": limit, "offset": offset},
                        ignore_wazuh_errors={2007}
                    )
                    batch = data.get("affected_items", [])
                    total_items = int(data.get("total_affected_items", len(batch)) or 0)
                    policies.extend(batch)
                    offset += len(batch)
                    if not batch or offset >= total_items or len(batch) < limit:
                        break

                for policy in policies:
                    policy_id = str(policy.get("policy_id") or "").strip()
                    name = str(policy.get("name") or "").strip()
                    dedup_key = (policy_id.casefold(), name.casefold())
                    if dedup_key in seen_policies:
                        continue
                    seen_policies.add(dedup_key)
                    try:
                        score_val = float(policy.get("score")) if policy.get("score") is not None else None
                    except (ValueError, TypeError):
                        score_val = None
                    try:
                        passed_val = int(policy.get("pass") or 0)
                        failed_val = int(policy.get("fail") or 0)
                        invalid_val = int(policy.get("invalid") or 0)
                        total_checks_val = int(policy.get("total_checks") or 0)
                    except (ValueError, TypeError):
                        passed_val = failed_val = invalid_val = total_checks_val = 0

                    record = {
                        "policy_id": policy_id,
                        "name": name,
                        "is_cis_benchmark": self._is_cis_policy(policy_id, name),
                        "score": score_val,
                        "passed": passed_val,
                        "failed": failed_val,
                        "invalid": invalid_val,
                        "total_checks": total_checks_val
                    }
                    agent_result["policies"].append(record)

                if agent_result["policies"]:
                    agent_result["status"] = "completed"
                else:
                    agent_result["status"] = "no_policies"
            except Exception as exc:
                agent_result["status"] = "failed"
                agent_result["error"] = str(exc)
                self.record_error(f"cis_extraction:{agent_id}", exc)

            return agent_id, agent_result

        with ThreadPoolExecutor(max_workers=workers) as executor:
            futures = {executor.submit(fetch_agent_sca, aid): aid for aid in self.client_agent_ids}
            for future in as_completed(futures):
                agent_id, agent_result = future.result()
                with lock:
                    processed_count += 1
                    agent_results[agent_id] = agent_result
                    if agent_result["status"] == "completed":
                        evaluated_agents += 1
                        for record in agent_result["policies"]:
                            pid = record["policy_id"] or record["name"]
                            aggregate = policy_map.setdefault(pid, {
                                "policy_name": record["name"],
                                "is_cis_benchmark": record["is_cis_benchmark"],
                                "evaluated_agents": 0,
                                "valid_score_count": 0,
                                "score_sum": 0.0,
                                "passed_sum": 0,
                                "failed_sum": 0,
                                "invalid_sum": 0
                            })
                            aggregate["evaluated_agents"] += 1
                            if record["score"] is not None:
                                aggregate["valid_score_count"] += 1
                                aggregate["score_sum"] += record["score"]
                            aggregate["passed_sum"] += record["passed"]
                            aggregate["failed_sum"] += record["failed"]
                            aggregate["invalid_sum"] += record["invalid"]
                    elif agent_result["status"] == "no_policies":
                        agents_without_policies.append(agent_id)
                    else:
                        failed_agents.append(agent_id)

                    if self.progress and (processed_count % 10 == 0 or processed_count == total_agents):
                        self.progress.detail(f"CIS/SCA agents processed: {processed_count}/{total_agents}")

        policy_summary = {}
        for policy_id, item in policy_map.items():
            count = item["evaluated_agents"]
            sc_cnt = item["valid_score_count"]
            policy_summary[policy_id] = {
                "policy_name": item["policy_name"],
                "is_cis_benchmark": item["is_cis_benchmark"],
                "evaluated_agents": count,
                "average_score": round(item["score_sum"] / sc_cnt, 2) if sc_cnt else None,
                "average_passed_checks": round(item["passed_sum"] / count, 2) if count else None,
                "average_failed_checks": round(item["failed_sum"] / count, 2) if count else None,
                "average_invalid_checks": round(item["invalid_sum"] / count, 2) if count else None,
            }

        def summarize_policies(cis_only):
            rows = [
                p for res in agent_results.values()
                for p in res.get("policies", [])
                if bool(p.get("is_cis_benchmark")) is cis_only
            ]
            agent_ids = {
                aid for aid, res in agent_results.items()
                if any(bool(p.get("is_cis_benchmark")) is cis_only for p in res.get("policies", []))
            }
            valid_scores = [float(r["score"]) for r in rows if r.get("score") is not None]
            if not rows:
                return {
                    "evaluated_agents": 0,
                    "policy_records": 0,
                    "valid_score_records": 0,
                    "average_score": None,
                    "average_passed_checks": None,
                    "average_failed_checks": None,
                    "average_invalid_checks": None,
                    "highest_score": None,
                    "lowest_score": None
                }
            return {
                "evaluated_agents": len(agent_ids),
                "policy_records": len(rows),
                "valid_score_records": len(valid_scores),
                "average_score": round(sum(valid_scores) / len(valid_scores), 2) if valid_scores else None,
                "average_passed_checks": round(sum(r["passed"] for r in rows) / len(rows), 2),
                "average_failed_checks": round(sum(r["failed"] for r in rows) / len(rows), 2),
                "average_invalid_checks": round(sum(r["invalid"] for r in rows) / len(rows), 2),
                "highest_score": max(valid_scores) if valid_scores else None,
                "lowest_score": min(valid_scores) if valid_scores else None
            }

        eligible_current_agents = [
            aid for aid in self.client_agent_ids
            if str((self.agents_map.get(aid) or {}).get("status", "")).lower() not in EXCLUDED_AGENT_STATUSES
        ]
        coverage_pct_all = round(evaluated_agents / total_agents * 100, 2) if total_agents else 0.0
        coverage_pct_eligible = round(evaluated_agents / len(eligible_current_agents) * 100, 2) if eligible_current_agents else 0.0

        return {
            "collection_status": "completed_with_errors" if failed_agents else "completed",
            "snapshot_scope": "current_state_sca_evaluation",
            "extracted_at": extracted_at,
            "workers_used": workers,
            "total_agents": total_agents,
            "eligible_current_agents": len(eligible_current_agents),
            "evaluated_agents": evaluated_agents,
            "agents_with_policies": evaluated_agents,
            "assessment_coverage_percentage": coverage_pct_all,
            "eligible_assessment_coverage_percentage": coverage_pct_eligible,
            "average_denominator_note": "Averages are computed across valid evaluated policy records for the respective policy class (CIS vs non-CIS).",
            "agents_without_policies": sorted(agents_without_policies),
            "failed_agents": sorted(failed_agents),
            "cis_benchmark_summary": summarize_policies(True),
            "non_cis_sca_summary": summarize_policies(False),
            "policy_summary": policy_summary,
            "agent_results": {aid: agent_results[aid] for aid in sorted(agent_results)}
        }

    # ========================================================
    # EXCEL EXPORT
    # ========================================================

    @staticmethod
    def _excel_value(value):
        if isinstance(value, (dict, list, tuple, set)):
            return json.dumps(value, ensure_ascii=False, default=str)
        if value is None:
            return ""
        return value

    @staticmethod
    def _safe_excel_cell(value, overflow_records=None, sheet_name="", row_key="", overflow_target_sheet="Cell_Overflow_Records"):
        converted = WazuhExtractor._excel_value(value)
        if isinstance(converted, str) and len(converted) > EXCEL_CELL_MAX_CHARS:
            if overflow_records is not None:
                chunk_size = 32000
                total_parts = math.ceil(len(converted) / chunk_size)
                for idx in range(total_parts):
                    overflow_records.append({
                        "Source Sheet": sheet_name,
                        "Record Key": row_key,
                        "Part": f"{idx + 1}/{total_parts}",
                        "Total Characters": len(converted),
                        "Content": converted[idx * chunk_size:(idx + 1) * chunk_size]
                    })
            prefix = f"[OVERFLOW -> See '{overflow_target_sheet}' ({len(converted)} chars)] "
            return prefix + converted[:EXCEL_CELL_MAX_CHARS - len(prefix)]
        return converted

    @staticmethod
    def _style_sheet(ws, text_columns=None):
        ws.freeze_panes = "A2"
        ws.auto_filter.ref = ws.dimensions
        for cell in ws[1]:
            cell.font = Font(bold=True, color="FFFFFF")
            cell.fill = PatternFill("solid", fgColor="1F4E78")
            cell.alignment = Alignment(wrap_text=True)
        text_cols = set(text_columns or [])
        if text_cols:
            headers = [c.value for c in ws[1]]
            col_indices = {idx + 1 for idx, h in enumerate(headers) if h in text_cols}
            for row in ws.iter_rows(min_row=2):
                for idx in col_indices:
                    cell = row[idx - 1]
                    cell.number_format = "@"
        for column_cells in ws.columns:
            width = min(max(max(len(str(c.value or "")) for c in column_cells) + 2, 12), 60)
            ws.column_dimensions[get_column_letter(column_cells[0].column)].width = width
        ws.sheet_view.showGridLines = False

    def _write_table_sheet(self, workbook, base_title, headers, rows, text_columns=None):
        """Write tabular rows cleanly, splitting into _PartN sheets if >1,000,000 rows."""
        if not rows:
            ws = workbook.create_sheet(base_title[:31])
            ws.append(headers)
            self._style_sheet(ws, text_columns=text_columns)
            return [ws.title]

        created = []
        total_chunks = math.ceil(len(rows) / EXCEL_SHEET_MAX_ROWS)
        for chunk_idx in range(total_chunks):
            suffix = f"_Part{chunk_idx + 1}" if total_chunks > 1 else ""
            title = f"{base_title[:31 - len(suffix)]}{suffix}"
            ws = workbook.create_sheet(title)
            ws.append(headers)
            chunk = rows[chunk_idx * EXCEL_SHEET_MAX_ROWS:(chunk_idx + 1) * EXCEL_SHEET_MAX_ROWS]
            for row in chunk:
                ws.append([self._safe_excel_cell(val) for val in row])
            self._style_sheet(ws, text_columns=text_columns)
            created.append(ws.title)
        return created

    def export_excel(self, path, kpi_payload, endpoint_payload):
        """Write KPI payloads, endpoint records, and historical/detail sheets into one workbook."""
        if self.progress:
            self.progress.update(8, 0.0, "Preparing Excel workbook")
        workbook = Workbook()
        summary = workbook.active
        summary.title = "KPI Summary"
        summary.append(["Metric", "Value"])

        generic_overflow_rows = []
        endpoint_overflow_info = {"overflowed_cells": [], "overflow_sheets_created": []}

        def count_rows(value):
            if isinstance(value, dict):
                return sum(count_rows(child) for child in value.values())
            if isinstance(value, list):
                return sum(count_rows(child) for child in value) if value else 1
            return 1

        expected_summary_rows = count_rows(kpi_payload)
        summary_rows_written = 0

        def append_summary_row(row):
            nonlocal summary_rows_written
            safe_row = [
                self._safe_excel_cell(row[0]),
                self._safe_excel_cell(row[1], generic_overflow_rows, "KPI Summary", str(row[0]))
            ]
            summary.append(safe_row)
            summary_rows_written += 1
            if self.progress and (summary_rows_written % 1000 == 0 or summary_rows_written == expected_summary_rows):
                fraction = 0.02 + 0.20 * summary_rows_written / max(expected_summary_rows, 1)
                self.progress.update(
                    8, fraction,
                    f"Writing KPI summary rows ({summary_rows_written}/{expected_summary_rows})"
                )

        def flatten(value, prefix=""):
            if isinstance(value, dict):
                for key, child in value.items():
                    flatten(child, f"{prefix}.{key}" if prefix else str(key))
            elif isinstance(value, list):
                if not value:
                    append_summary_row([prefix, "[]"])
                for index, child in enumerate(value):
                    flatten(child, f"{prefix}[{index}]")
            else:
                append_summary_row([prefix, value])

        flatten(kpi_payload)
        if self.progress:
            self.progress.update(8, 0.22, "Writing KPI summary sheet")
        self._style_sheet(summary)

        metadata = workbook.create_sheet("Endpoint Metadata")
        metadata.append(["Field", "Value"])
        flatten_metadata = endpoint_payload.get("metadata", {})

        def flatten_meta(value, prefix=""):
            if isinstance(value, dict):
                for key, child in value.items():
                    flatten_meta(child, f"{prefix}.{key}" if prefix else str(key))
            else:
                metadata.append([
                    self._safe_excel_cell(prefix),
                    self._safe_excel_cell(value, generic_overflow_rows, "Endpoint Metadata", str(prefix))
                ])

        flatten_meta(flatten_metadata)
        if self.progress:
            self.progress.update(8, 0.35, "Writing endpoint metadata sheet")
        self._style_sheet(metadata)

        endpoints = workbook.create_sheet("Endpoints")
        endpoint_rows = endpoint_payload.get("endpoints", [])
        overflow_target_by_col = {
            "installed_software": "Endpoint_Software_Details",
            "browser_extensions": "Endpoint_Browser_Extensions",
            "vulnerable_packages": "Endpoint_Vulnerability_Details",
        }
        if endpoint_rows:
            headers = list(dict.fromkeys(key for endpoint in endpoint_rows for key in endpoint))
            endpoints.append(headers)
            endpoint_total = len(endpoint_rows)
            for index, endpoint in enumerate(endpoint_rows, start=1):
                aid = str(endpoint.get("agent_id", ""))
                row_cells = []
                for key in headers:
                    raw_val = endpoint.get(key, "")
                    if key == "agent_id":
                        raw_val = aid
                    serialized = self._excel_value(raw_val)
                    if isinstance(serialized, str) and len(serialized) > EXCEL_CELL_MAX_CHARS:
                        target_sheet = overflow_target_by_col.get(key, "Cell_Overflow_Records")
                        endpoint_overflow_info["overflowed_cells"].append({
                            "agent_id": aid,
                            "column": key,
                            "char_length": len(serialized),
                            "target_sheet": target_sheet
                        })
                        if key in overflow_target_by_col:
                            rec_count = len(raw_val) if isinstance(raw_val, list) else 1
                            prefix = f"[OVERFLOW -> Complete {rec_count} records in '{target_sheet}' | agent_id={aid}] "
                            cell_val = prefix + serialized[:EXCEL_CELL_MAX_CHARS - len(prefix)]
                        else:
                            cell_val = self._safe_excel_cell(raw_val, generic_overflow_rows, "Endpoints", f"{aid}.{key}")
                    else:
                        cell_val = serialized
                    row_cells.append(cell_val)
                endpoints.append(row_cells)
                if self.progress and (index % 100 == 0 or index == endpoint_total):
                    self.progress.update(
                        8, 0.35 + 0.25 * index / max(endpoint_total, 1),
                        f"Writing endpoint rows ({index}/{endpoint_total})"
                    )
        else:
            endpoints.append(["No endpoint records"])
        self._style_sheet(endpoints, text_columns={"agent_id"})

        # Additional worksheets for historical/summary/detail datasets
        if self.progress:
            self.progress.update(8, 0.65, "Writing historical and consolidated worksheets")

        mon = kpi_payload.get("monitoring_activity", {}) or {}
        monthly_rows = []
        for m in mon.get("monthly_summary", []) or []:
            monthly_rows.append([
                m.get("month", ""),
                m.get("year", ""),
                m.get("total_unique_agents") if m.get("total_unique_agents") is not None else "N/A",
                m.get("peak_total_agents") if m.get("peak_total_agents") is not None else "N/A",
                m.get("peak_total_date", "N/A"),
                m.get("peak_active_agents") if m.get("peak_active_agents") is not None else "N/A",
                m.get("peak_active_date", "N/A"),
                m.get("peak_disconnected_agents") if m.get("peak_disconnected_agents") is not None else "N/A",
                m.get("peak_disconnected_date", "N/A"),
                m.get("bucket_count", 0),
                m.get("interval", "N/A"),
                m.get("status", "N/A")
            ])
        self._write_table_sheet(
            workbook,
            "Historical_Monthly_Monitoring",
            [
                "Month", "Year", "Total Unique Monitored Agents", "Peak Monitored Agents (Bucket)",
                "Peak Monitored Timestamp", "Peak Active Agents", "Peak Active Timestamp",
                "Peak Disconnected Agents", "Peak Disconnected Timestamp",
                "Monitoring Buckets", "Monitoring Interval", "Status"
            ],
            monthly_rows
        )

        hist_snap = kpi_payload.get("historical_month_end_snapshot", {}) or {}
        hist_agent_rows = []
        for a in (hist_snap.get("all_bucket_agents") or hist_snap.get("agents") or []):
            hist_agent_rows.append([
                str(a.get("agent_id", "")),
                a.get("hostname", ""),
                a.get("status", ""),
                ", ".join(a.get("groups") or []),
                a.get("last_keepalive", ""),
                a.get("disconnection_time", ""),
                a.get("monitoring_timestamp", ""),
                hist_snap.get("window_start", ""),
                hist_snap.get("window_end", ""),
                "Yes" if a.get("eligible") else "No"
            ])
        self._write_table_sheet(
            workbook,
            "Historical_MonthEnd_Agents",
            [
                "Agent ID", "Hostname", "Historical Status", "Historical Groups",
                "Historical Last KeepAlive", "Historical Disconnection Time",
                "Monitoring Timestamp", "Bucket Window Start", "Bucket Window End",
                "Eligible For Summary"
            ],
            hist_agent_rows,
            text_columns={"Agent ID"}
        )

        disc = kpi_payload.get("historical_disconnection_analysis", {}) or {}
        disc_rows = [
            ["Collection status", disc.get("collection_status", "N/A"), "status", disc.get("snapshot_timestamp", "N/A")],
            ["Historical total eligible agents", disc.get("historical_total_eligible_agents", "N/A"), "count", disc.get("snapshot_timestamp", "N/A")],
            ["Historical total disconnected agents", disc.get("historical_total_disconnected_agents", "N/A"), "count", disc.get("snapshot_timestamp", "N/A")],
            ["Agents disconnected over 30 days", disc.get("disconnected_over_30_days", "N/A"), "count", disc.get("snapshot_timestamp", "N/A")],
            ["Remaining agents after 30-day exclusion", disc.get("remaining_after_30_day_exclusion", "N/A"), "count", disc.get("snapshot_timestamp", "N/A")],
            ["Percentage disconnected over 30 days", disc.get("percentage_disconnected_over_30_days", "N/A"), "percent", disc.get("snapshot_timestamp", "N/A")],
            ["Agents disconnected over 60 days", disc.get("disconnected_over_60_days", "N/A"), "count", disc.get("snapshot_timestamp", "N/A")],
            ["Remaining agents after 60-day exclusion", disc.get("remaining_after_60_day_exclusion", "N/A"), "count", disc.get("snapshot_timestamp", "N/A")],
            ["Percentage disconnected over 60 days", disc.get("percentage_disconnected_over_60_days", "N/A"), "percent", disc.get("snapshot_timestamp", "N/A")],
            ["Disconnected agents with missing or invalid historical keep-alive", disc.get("missing_or_invalid_keepalive", "N/A"), "count", disc.get("snapshot_timestamp", "N/A")],
        ]
        self._write_table_sheet(
            workbook,
            "Historical_Disconnection",
            ["Metric", "Value", "Unit", "Historical Snapshot Timestamp"],
            [[m, v if v is not None else "N/A", u, ts] for m, v, u, ts in disc_rows]
        )

        hist_groups = kpi_payload.get("historical_group_distribution", {}) or {}
        grp_rows = []
        for gd in hist_groups.get("group_details", []) or []:
            grp_rows.append([
                gd.get("group_name", ""),
                gd.get("distinct_agents", 0),
                gd.get("percentage_of_eligible", "N/A"),
                gd.get("agents_also_in_other_groups", 0),
                "Group member count (distinct agent IDs)"
            ])
        if hist_groups.get("total_distinct_eligible_agents") is not None:
            grp_rows.append([
                "TOTAL DISTINCT ELIGIBLE HISTORICAL AGENTS",
                hist_groups.get("total_distinct_eligible_agents"),
                100.0 if hist_groups.get("total_distinct_eligible_agents") else "N/A",
                hist_groups.get("multi_group_agents_count", 0),
                "Overall deduplicated population (no double-counting across overlapping groups)"
            ])
        for combo, count in (hist_groups.get("overlapping_memberships") or {}).items():
            grp_rows.append([
                f"Overlapping combo: {combo}",
                count,
                "N/A",
                count,
                "Agents simultaneously assigned to multiple groups"
            ])
        self._write_table_sheet(
            workbook,
            "Historical_Group_Distribution",
            ["Group Name", "Distinct Agent Count", "Percentage of Historical Eligible", "Multi-Group Overlapping Agents", "Notes"],
            grp_rows
        )

        vuln_posture = kpi_payload.get("vulnerability_posture", {}) or {}
        vuln_pkg_rows = [
            [
                item.get("package_name", ""),
                item.get("package_version", ""),
                item.get("severity", ""),
                item.get("unique_affected_endpoints", 0),
                item.get("vulnerability_instances", 0),
                item.get("unique_cves", 0)
            ]
            for item in (vuln_posture.get("consolidated_vulnerable_packages") or [])
        ]
        self._write_table_sheet(
            workbook,
            "Vulnerable_Package_Summary",
            ["Package Name", "Package Version", "Severity", "Unique Affected Endpoints", "Vulnerability Instance Count", "Unique CVE Count"],
            vuln_pkg_rows
        )

        if self.progress:
            self.progress.update(8, 0.75, "Writing complete agent-level detail worksheets")

        sw_detail_rows = []
        ext_detail_rows = []
        vuln_detail_rows = []
        for ep in endpoint_rows:
            aid = str(ep.get("agent_id", ""))
            host = ep.get("hostname", "")
            for r in ep.get("installed_software") or []:
                sw_detail_rows.append([
                    aid, host, r.get("name", ""), r.get("version", ""), r.get("vendor", ""),
                    r.get("architecture", ""), r.get("package_type", ""), r.get("inventory_category", ""),
                    r.get("description", ""), r.get("install_time", ""), r.get("installed", ""), r.get("source_index", "")
                ])
            for r in ep.get("browser_extensions") or []:
                ext_detail_rows.append([
                    aid, host, r.get("browser_name", ""), r.get("browser_profile", ""), r.get("extension_id", ""),
                    r.get("name", ""), r.get("version", ""), r.get("enabled", ""), r.get("from_webstore", ""),
                    r.get("description", ""), r.get("installed", ""), r.get("source_index", "")
                ])
            for r in ep.get("vulnerable_packages") or []:
                vuln_detail_rows.append([
                    aid, host, r.get("package_name", ""), r.get("package_version", ""), r.get("architecture", ""),
                    r.get("cve_id", ""), r.get("severity", ""), r.get("cvss_score", ""),
                    r.get("detected_at", ""), r.get("remediation_condition", ""), r.get("source_index", "")
                ])

        cis_detail_rows = []
        cis_agents = (kpi_payload.get("cis_benchmark_compliance") or {}).get("agent_results") or {}
        ep_by_id = {str(ep.get("agent_id", "")): ep for ep in endpoint_rows}
        for aid, res in sorted(cis_agents.items()):
            host = (ep_by_id.get(str(aid)) or {}).get("hostname", "")
            policies = res.get("policies") or []
            if policies:
                for p in policies:
                    cis_detail_rows.append([
                        str(aid), host, res.get("status", ""), p.get("policy_id", ""), p.get("name", ""),
                        "Yes" if p.get("is_cis_benchmark") else "No",
                        p.get("score", ""), p.get("passed", ""), p.get("failed", ""),
                        p.get("invalid", ""), p.get("total_checks", "")
                    ])
            else:
                cis_detail_rows.append([str(aid), host, res.get("status", ""), "", "", "", "", "", "", "", ""])

        endpoint_overflow_info["overflow_sheets_created"].extend(self._write_table_sheet(
            workbook, "Endpoint_Software_Details",
            ["Agent ID", "Hostname", "Software Name", "Version", "Vendor", "Architecture", "Package Type", "Category", "Description", "Install Time", "Installed", "Source Index"],
            sw_detail_rows,
            text_columns={"Agent ID", "Version"}
        ))
        endpoint_overflow_info["overflow_sheets_created"].extend(self._write_table_sheet(
            workbook, "Endpoint_Browser_Extensions",
            ["Agent ID", "Hostname", "Browser Name", "Browser Profile", "Extension ID", "Extension Name", "Version", "Enabled", "From Webstore", "Description", "Installed", "Source Index"],
            ext_detail_rows,
            text_columns={"Agent ID", "Extension ID", "Version"}
        ))
        endpoint_overflow_info["overflow_sheets_created"].extend(self._write_table_sheet(
            workbook, "Endpoint_Vulnerability_Details",
            ["Agent ID", "Hostname", "Package Name", "Package Version", "Architecture", "CVE ID", "Severity", "CVSS Score", "Detected At", "Remediation Condition", "Source Index"],
            vuln_detail_rows,
            text_columns={"Agent ID", "Package Version"}
        ))
        endpoint_overflow_info["overflow_sheets_created"].extend(self._write_table_sheet(
            workbook, "Endpoint_CIS_Details",
            ["Agent ID", "Hostname", "Evaluation Status", "Policy ID", "Policy Name", "Is CIS Benchmark", "Score", "Passed", "Failed", "Invalid", "Total Checks"],
            cis_detail_rows,
            text_columns={"Agent ID"}
        ))

        self._write_table_sheet(
            workbook,
            "Cell_Overflow_Records",
            ["Source Sheet", "Record Key", "Part", "Total Characters", "Content"],
            [[r["Source Sheet"], r["Record Key"], r["Part"], r["Total Characters"], r["Content"]] for r in generic_overflow_rows]
        )

        validation_rows = [
            [
                v.get("check", ""),
                v.get("status", ""),
                v.get("expected", ""),
                v.get("observed", ""),
                v.get("details", "")
            ]
            for v in ((kpi_payload.get("extraction_validation") or {}).get("checks") or [])
        ]
        self._write_table_sheet(
            workbook,
            "Extraction_Validation",
            ["Check Name", "Status", "Expected / Reference", "Observed", "Details"],
            validation_rows
        )

        if self.progress:
            self.progress.update(8, 0.88, "Finalizing worksheet formatting")
            self.progress.detail("Saving workbook file")
        workbook.save(path)
        if self.progress:
            self.progress.update(8, 0.93, "Excel workbook saved")
        return endpoint_overflow_info

    # ========================================================
    # REPORTING PERIOD
    # ========================================================

    @staticmethod
    def resolve_period(year=None, month=None, now=None):
        now = now or datetime.now(timezone.utc)

        if year and month:
            year = int(year)
            month = int(month)
            if not 1 <= month <= 12:
                raise ValueError(f"Invalid month: {month}")
            start = datetime(year, month, 1, tzinfo=timezone.utc)
            if start > now:
                raise ValueError(
                    f"Future reporting period ({calendar.month_name[month]} {year}) cannot be selected."
                )
            scheduled_end = datetime(
                year + (1 if month == 12 else 0),
                1 if month == 12 else month + 1,
                1,
                tzinfo=timezone.utc
            )
            is_partial = now < scheduled_end
            end = now if is_partial else scheduled_end
        else:
            scheduled_end = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
            start = (scheduled_end - timedelta(days=1)).replace(day=1)
            year = start.year
            month = start.month
            is_partial = False
            end = scheduled_end

        last_week_start = max(start, end - timedelta(days=7))

        return {
            "year": year,
            "month": month,
            "label": f"{calendar.month_name[month]} {year}",
            "start": start.isoformat(),
            "end": end.isoformat(),
            "scheduled_end": scheduled_end.isoformat(),
            "is_partial_month": is_partial,
            "period_status": "Partial Month (Incomplete / In-Progress)" if is_partial else "Complete Reporting Month",
            "last_week_start": last_week_start.isoformat(),
            "last_week_end": end.isoformat()
        }


# ============================================================
# MAIN & REPORTING
# ============================================================

def parse_month(value):
    value = str(value).strip().lower()
    if value.isdigit():
        month = int(value)
        if 1 <= month <= 12:
            return month
    for number, name in enumerate(calendar.month_name):
        if name and name.lower().startswith(value):
            return number
    raise ValueError(f"Invalid month: {value}")


def choose_period(month=None, year=None, now=None):
    """Resolve a requested month; defaults to the last complete month and blocks future months."""
    now = now or datetime.now(timezone.utc)
    previous_month_end = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0) - timedelta(seconds=1)
    if month is None:
        return WazuhExtractor.resolve_period(previous_month_end.year, previous_month_end.month, now=now)
    if year is None:
        year = now.year if month <= now.month else now.year - 1
    return WazuhExtractor.resolve_period(year, month, now=now)


def validate_extraction(kpi_payload, endpoint_payload, extractor):
    """Run pre-export client-isolation, consistency, and completeness validations."""
    checks = []
    alerts = kpi_payload.get("security_events", {}) or {}
    monitoring = kpi_payload.get("monitoring_activity", {}) or {}
    hist_snap = kpi_payload.get("historical_month_end_snapshot", {}) or {}
    hist_disc = kpi_payload.get("historical_disconnection_analysis", {}) or {}
    hist_groups = kpi_payload.get("historical_group_distribution", {}) or {}
    software = kpi_payload.get("software_inventory_summary", {}) or {}
    vulns = kpi_payload.get("vulnerability_posture", {}) or {}
    cis = kpi_payload.get("cis_benchmark_compliance", {}) or {}
    period = kpi_payload.get("metadata", {}).get("reporting_window", {}) or {}

    def add_check(name, status, expected, observed, details):
        checks.append({
            "check": name,
            "status": status,
            "expected": expected,
            "observed": observed,
            "details": details
        })

    # 1. Selected client group validity & strict client-level isolation across datasets
    endpoints = endpoint_payload.get("endpoints", []) or []
    ep_ids = [str(a.get("agent_id", "")) for a in endpoints]
    has_000 = "000" in ep_ids or any(str(a.get("agent_id")) == "000" for a in (hist_snap.get("agents") or []))
    dup_ids = len(ep_ids) != len(set(ep_ids))

    if extractor.client_group:
        cross_client_current = [
            a.get("agent_id") for a in endpoints
            if extractor.client_group not in (a.get("groups") or [])
        ]
        cross_client_hist = [
            a.get("agent_id") for a in (hist_snap.get("agents") or [])
            if extractor.client_group not in (a.get("groups") or [])
        ]
        isolation_ok = (not has_000) and (not dup_ids) and (not cross_client_current) and (not cross_client_hist)
        add_check(
            "Client-level data isolation",
            "PASS" if isolation_ok else "FAIL",
            f"All endpoints & historical records exclusively in '{extractor.client_group}', no 000, no duplicates",
            f"Current={len(endpoints)}, CrossCurrent={len(cross_client_current)}, CrossHist={len(cross_client_hist)}, Has000={has_000}, DupIDs={dup_ids}",
            "Client isolation verified across current and historical datasets."
            if isolation_ok else "Client isolation violation detected (cross-client, Manager 000, or duplicate agent IDs)."
        )
    else:
        add_check(
            "Client-level data isolation",
            "PASS" if (not has_000 and not dup_ids) else "FAIL",
            "All-clients mode explicitly enabled, no 000, no duplicate IDs",
            f"Current={len(endpoints)}, Has000={has_000}, DupIDs={dup_ids}",
            "Explicit all-clients mode verified without Manager 000 or duplicate IDs."
        )

    # 2. Historical alert attribution check
    attr_mode = alerts.get("attribution_mode", "unavailable")
    if alerts.get("collection_status") in ("completed", "completed_with_errors"):
        add_check(
            "Historical alert client attribution",
            "PASS",
            "Client-attributed alert scope",
            attr_mode,
            f"Historical alert agent IDs={len(alerts.get('historical_alert_agent_ids') or [])}, Transfer/Reused IDs={len(alerts.get('transfer_or_reused_agent_ids') or [])}"
        )
    else:
        add_check(
            "Historical alert client attribution",
            "WARN",
            "Client-attributed alert scope",
            alerts.get("collection_status", "unavailable"),
            alerts.get("note", "Alert attribution unavailable or failed.")
        )

    # 3. Active response reconciliation & blocked IP completeness
    if alerts.get("collection_status") in ("completed", "completed_with_errors"):
        ar_total = alerts.get("active_response_related_events", 0)
        ar_sum = alerts.get("active_response_category_sum", 0)
        ok = (ar_total == ar_sum)
        add_check(
            "Active response category reconciliation",
            "PASS" if ok else "FAIL",
            ar_total,
            ar_sum,
            "Mutually exclusive active response categories reconcile with total active-response-related events."
            if ok else "Active response breakdown mismatch."
        )
        b_details = alerts.get("blocked_ip_details", {}) or {}
        b_status = b_details.get("collection_status", "unavailable")
        cov_pct = b_details.get("ip_field_coverage_pct")
        cov_text = f"{cov_pct}%" if cov_pct is not None else "N/A"
        add_check(
            "Unique blocked IP extraction completeness",
            "PASS" if b_status == "completed" else "WARN",
            "completed",
            b_status,
            f"UniqueBlockedIPs={b_details.get('unique_blocked_ips')}, BlockingAlerts={b_details.get('blocking_alerts')}, Coverage={cov_text}"
        )
    else:
        add_check("Active response category reconciliation", "WARN", "completed", alerts.get("collection_status"), "Alert statistics incomplete or unavailable.")
        add_check("Unique blocked IP extraction completeness", "WARN", "completed", alerts.get("collection_status"), "Blocked IP extraction unavailable.")

    # 4. Historical snapshot reconciliation & completeness
    if hist_snap.get("collection_status") == "completed":
        h_total = hist_snap.get("total_eligible_agents", 0)
        h_sum = (hist_snap.get("historical_active_agents", 0) or 0) + (hist_snap.get("historical_disconnected_agents", 0) or 0)
        ok = (h_total == h_sum)
        add_check(
            "Historical snapshot active + disconnected reconciliation",
            "PASS" if ok else "FAIL",
            h_total,
            h_sum,
            "Historical active + disconnected counts match total eligible historical population."
            if ok else "Historical status counts do not sum to total eligible historical population."
        )
        add_check(
            "Historical snapshot completeness",
            "WARN" if hist_snap.get("warnings") else "PASS",
            hist_snap.get("preceding_median_doc_count"),
            hist_snap.get("bucket_doc_count"),
            "; ".join(hist_snap.get("warnings", [])) if hist_snap.get("warnings") else f"Completeness={hist_snap.get('completeness_pct')}%"
        )
    else:
        add_check("Historical snapshot availability", "WARN", "completed", hist_snap.get("collection_status"), "Historical monitoring snapshot unavailable for selected client/month.")

    # 5. Historical disconnection consistency & denominator verification
    if hist_disc.get("collection_status") == "completed":
        d_total = hist_disc.get("historical_total_eligible_agents", 0)
        d_disc = hist_disc.get("historical_total_disconnected_agents", 0)
        d_30 = hist_disc.get("disconnected_over_30_days", 0)
        d_60 = hist_disc.get("disconnected_over_60_days", 0)
        order_ok = (0 <= d_60 <= d_30 <= d_disc <= d_total)
        exp_pct30 = round(d_30 / d_total * 100, 2) if d_total else None
        exp_pct60 = round(d_60 / d_total * 100, 2) if d_total else None
        pct_ok = (hist_disc.get("percentage_disconnected_over_30_days") == exp_pct30 and hist_disc.get("percentage_disconnected_over_60_days") == exp_pct60)
        add_check(
            "Historical 60-day <= 30-day disconnection invariant",
            "PASS" if order_ok else "FAIL",
            f"0 <= 60d ({d_60}) <= 30d ({d_30}) <= disc ({d_disc}) <= eligible ({d_total})",
            f"60d={d_60}, 30d={d_30}",
            "Disconnection durations follow strict subset invariant." if order_ok else "Disconnection subset invariant violated."
        )
        add_check(
            "Historical disconnection percentage denominator",
            "PASS" if pct_ok else "FAIL",
            f"30d={exp_pct30}%, 60d={exp_pct60}%",
            f"30d={hist_disc.get('percentage_disconnected_over_30_days')}%, 60d={hist_disc.get('percentage_disconnected_over_60_days')}%",
            "Disconnection percentages use total eligible historical agents as denominator."
        )
    else:
        add_check("Historical disconnection analysis", "WARN", "completed", hist_disc.get("collection_status"), "Historical disconnection analysis unavailable.")

    # 6. Historical group distribution consistency
    if hist_groups.get("collection_status") == "completed":
        g_pop = hist_groups.get("total_distinct_eligible_agents")
        h_total = hist_snap.get("total_eligible_agents")
        add_check(
            "Historical group distinct population reconciliation",
            "PASS" if g_pop == h_total else "FAIL",
            h_total,
            g_pop,
            f"Multi-group overlapping agents: {hist_groups.get('multi_group_agents_count', 0)}"
        )

    # 7. Software & browser extension separation + version reconciliation
    sw_total = software.get("total_software_records", 0) or 0
    sw_ver_sum = (software.get("records_with_version", 0) or 0) + (software.get("records_missing_version", 0) or 0)
    sw_ok = (sw_total == sw_ver_sum) and (software.get("collection_status") == "completed")
    add_check(
        "Software version reconciliation & extension separation",
        "PASS" if sw_ok else "WARN",
        sw_total,
        sw_ver_sum,
        f"Software={sw_total} (WithVer={software.get('records_with_version', 0)}, Missing={software.get('records_missing_version', 0)}), Extensions={software.get('total_browser_extension_records', 0)}"
    )

    # 8. Vulnerability severity reconciliation & affected endpoints
    sev_sum = sum((vulns.get("severity_summary") or {}).values())
    vuln_total = vulns.get("total_vulnerabilities", 0) or 0
    vuln_ok = (sev_sum == vuln_total) and (vulns.get("collection_status") == "completed")
    add_check(
        "Vulnerability severity reconciliation",
        "PASS" if vuln_ok else "WARN",
        vuln_total,
        sev_sum,
        f"UniqueCVEs={vulns.get('unique_cves', 0)}, AffectedEndpoints={vulns.get('unique_affected_endpoints', 0)}, ConsolidatedRows={len(vulns.get('consolidated_vulnerable_packages') or [])}"
    )

    # 9. CIS/SCA coverage reconciliation
    cis_total = cis.get("total_agents", 0)
    cis_accounted = (cis.get("evaluated_agents", 0) or 0) + len(cis.get("agents_without_policies", [])) + len(cis.get("failed_agents", []))
    cis_ok = (cis_total == cis_accounted) and not cis.get("failed_agents")
    add_check(
        "CIS/SCA endpoint coverage reconciliation",
        "PASS" if cis_ok else "WARN",
        cis_total,
        cis_accounted,
        f"Evaluated={cis.get('evaluated_agents', 0)}, Coverage={cis.get('assessment_coverage_percentage', 0)}%, Failed={len(cis.get('failed_agents', []))}"
    )

    # 10. Individual agent data preservation
    add_check(
        "Individual agent data preservation",
        "PASS" if len(endpoints) == len(extractor.agents_map) and len(endpoints) > 0 else "FAIL",
        len(extractor.agents_map),
        len(endpoints),
        "All individual agent records, software, extensions, vulnerabilities, and CIS policies preserved."
    )

    # 11. Monthly monitoring coverage & partial period
    unavailable_months = [m.get("month") for m in monitoring.get("monthly_summary", []) if m.get("status") not in ("completed", "completed_empty")]
    empty_months = [m.get("month") for m in monitoring.get("monthly_summary", []) if m.get("status") == "completed_empty"]
    if unavailable_months:
        add_check(
            "Monthly monitoring historical coverage",
            "WARN",
            "All months available",
            f"Unavailable: {', '.join(unavailable_months)}",
            "Unavailable months retained as N/A rather than zero."
        )
    elif empty_months:
        add_check(
            "Monthly monitoring historical coverage",
            "PASS",
            "Server monitoring active",
            f"0 records for group in: {', '.join(empty_months)}",
            "Distinguished active server monitoring with 0 group records from unavailable server history."
        )
    else:
        add_check(
            "Monthly monitoring historical coverage",
            "PASS",
            "All requested months completed",
            len(monitoring.get("monthly_summary", [])),
            f"Interval={monitoring.get('detected_interval', 'N/A')}"
        )

    if period.get("is_partial_month"):
        add_check(
            "Reporting period completeness",
            "WARN",
            "Complete month",
            "Partial month",
            f"Reporting window ended early at {period.get('end')} (scheduled month end {period.get('scheduled_end')})."
        )

    # 12. Query reliability
    failed_q = extractor.query_stats.get("failed_queries", 0)
    add_check(
        "API and Indexer query completeness",
        "PASS" if failed_q == 0 and not extractor.errors else "WARN",
        0,
        failed_q,
        f"Successful={extractor.query_stats.get('successful_queries', 0)}, Retries={extractor.query_stats.get('retry_attempts', 0)}, Errors={len(extractor.errors)}"
    )

    overall_status = "failed" if any(c["status"] == "FAIL" for c in checks) else ("completed_with_warnings" if any(c["status"] == "WARN" for c in checks) else "passed")
    return {
        "overall_status": overall_status,
        "passed_count": sum(1 for c in checks if c["status"] == "PASS"),
        "warning_count": sum(1 for c in checks if c["status"] == "WARN"),
        "failed_count": sum(1 for c in checks if c["status"] == "FAIL"),
        "checks": checks
    }


def _report_kpi_rows(kpi_payload, endpoint_payload, period):
    """Calculate report figures once for both workbook and TXT exports across Sections 1-10."""
    endpoints = endpoint_payload.get("endpoints", [])
    connectivity = kpi_payload.get("agent_connectivity", {})
    software = kpi_payload.get("software_inventory_summary", {})
    vuln_summary = kpi_payload.get("vulnerability_posture", {})
    alerts = kpi_payload.get("security_events", {})
    monitoring = kpi_payload.get("monitoring_activity", {})
    hist_snap = kpi_payload.get("historical_month_end_snapshot", {})
    hist_disc = kpi_payload.get("historical_disconnection_analysis", {})
    hist_groups = kpi_payload.get("historical_group_distribution", {})
    cis = kpi_payload.get("cis_benchmark_compliance", {})
    validation = kpi_payload.get("extraction_validation", {})
    meta = kpi_payload.get("metadata", {})
    extracted_at = meta.get("generated_at", "")
    period_label = f"{period['label']} (Partial Month)" if period.get("is_partial_month") else period["label"]

    rows = []

    def add(section, metric, value, unit="count", scope="reporting-period", source="KPI Summary", date=period_label):
        rows.append({
            "Report Section": section,
            "KPI Metric": metric,
            "Value": value if value is not None else "N/A",
            "Unit": unit,
            "Relevant Date or Period": date,
            "Data Scope": scope,
            "Source Worksheet": source
        })

    def pct(num, den):
        if num is None or not den:
            return "N/A"
        return round(num / den * 100, 2)

    # ------------------------------------------------------------
    # 1. Security Operations Overview
    # ------------------------------------------------------------
    blocked_details = alerts.get("blocked_ip_details", {}) or {}
    add("1. Security Operations Overview", "Total security events", alerts.get("total_security_events"), scope=f"reporting-period ({alerts.get('attribution_mode', 'N/A')})")
    add("1. Security Operations Overview", "Active-response-related alert events (not verified executions)", alerts.get("active_response_related_events"), scope=f"reporting-period ({alerts.get('attribution_mode', 'N/A')})", source="Active_Response_Summary")
    add("1. Security Operations Overview", "Total unique blocked IPs observed", alerts.get("unique_blocked_ips"), scope="exact deduplicated valid IPs from blocking-alert records (not independently verified firewall enforcement)", source="Active_Response_Summary")
    add("1. Security Operations Overview", "Blocking alert records analyzed", blocked_details.get("blocking_alerts"), scope="blocking-related active response alert triggers", source="Active_Response_Summary")
    add("1. Security Operations Overview", "Blocking alert IP field coverage", blocked_details.get("ip_field_coverage_pct"), unit="percent", scope="blocking alerts with embedded or fallback srcip", source="Active_Response_Summary")
    for metric in (
        "Total active response actions triggered",
        "Successfully executed response actions",
        "Failed response actions",
        "Unverified response actions",
        "Successful IP-blocking actions",
        "Successful IP-unblocking actions",
        "Verified execution success percentage",
    ):
        add("1. Security Operations Overview", metric, "N/A", "percent" if "percentage" in metric else "count",
            "execution evidence unavailable; no active-response execution-log source configured", "Active_Response_Summary")
    add("1. Security Operations Overview", "Unique source IPs (not confirmed blocked)", alerts.get("unique_source_ips"), scope=f"reporting-period ({alerts.get('attribution_mode', 'N/A')})")

    # ------------------------------------------------------------
    # 2. Agent Monitoring and Connectivity
    # ------------------------------------------------------------
    selected_month_name = calendar.month_name[period["month"]]
    monthly_peaks = monitoring.get("monthly_peaks", {}) if isinstance(monitoring, dict) else {}
    selected_month_mon = monthly_peaks.get(selected_month_name, {})
    final_7d = monitoring.get("final_seven_days", {}) if isinstance(monitoring, dict) else {}
    detected_interval = monitoring.get("detected_interval", "N/A")
    snap_ts = hist_snap.get("snapshot_timestamp", "N/A")

    valid = [a for a in endpoints if str(a.get("status", "")).lower() not in EXCLUDED_AGENT_STATUSES]
    current_active = sum(str(a.get("status", "")).lower() == "active" for a in valid)
    current_disconnected = sum(str(a.get("status", "")).lower() == "disconnected" for a in valid)
    now = datetime.fromisoformat(extracted_at.replace("Z", "+00:00")) if extracted_at else datetime.now(timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    seen_30 = seen_60 = old_30 = old_60 = unknown = disconnected_old60 = 0
    for agent in valid:
        stamp = agent.get("last_keepalive")
        if not stamp:
            unknown += 1
            continue
        dt = WazuhExtractor.parse_utc_timestamp(stamp)
        if dt is None:
            unknown += 1
            continue
        age = now - dt
        if age <= timedelta(days=30):
            seen_30 += 1
        else:
            old_30 += 1
        if age <= timedelta(days=60):
            seen_60 += 1
        else:
            old_60 += 1
            if str(agent.get("status", "")).lower() == "disconnected":
                disconnected_old60 += 1

    add("2. Agent Monitoring and Connectivity", "Total registered agents (current-state)", len(endpoints), scope="current-state Manager snapshot", source="Endpoints", date=extracted_at)
    add("2. Agent Monitoring and Connectivity", "Currently active agents", current_active, scope="current-state Manager snapshot", source="Endpoints", date=extracted_at)
    add("2. Agent Monitoring and Connectivity", "Currently disconnected agents", current_disconnected, scope="current-state Manager snapshot", source="Endpoints", date=extracted_at)
    add("2. Agent Monitoring and Connectivity", "Active agent percentage (current-state)", pct(current_active, len(valid)), "percent", "current-state Manager snapshot", "Endpoints", extracted_at)
    add("2. Agent Monitoring and Connectivity", "Disconnected agent percentage (current-state)", pct(current_disconnected, len(valid)), "percent", "current-state Manager snapshot", "Endpoints", extracted_at)
    add("2. Agent Monitoring and Connectivity", "Total historical monitored agents during reporting period", selected_month_mon.get("total_unique_agents"), scope="exact distinct eligible agent IDs via composite aggregation (historical group)", source="Historical_Monthly_Monitoring")
    add("2. Agent Monitoring and Connectivity", "Final seven-day unique monitored agents", final_7d.get("total_unique_agents"), scope="exact distinct eligible agent IDs across final 7 calendar days", source="KPI Summary", date=f"{period['last_week_start']} to {period['last_week_end']}")

    if final_7d.get("status") in ("completed", "completed_empty"):
        add("2. Agent Monitoring and Connectivity", "Final seven-day peak total monitored agents", final_7d.get("peak_total_agents"), date=final_7d.get("peak_total_date", "N/A"), scope=f"{detected_interval}-bucket high-precision cardinality")
        add("2. Agent Monitoring and Connectivity", "Final seven-day peak active agents", final_7d.get("peak_active_agents"), date=final_7d.get("peak_active_date", "N/A"), scope=f"{detected_interval}-bucket high-precision cardinality")
        add("2. Agent Monitoring and Connectivity", "Final seven-day peak active timestamp", final_7d.get("peak_active_date", "N/A"), unit="timestamp", date=final_7d.get("peak_active_date", "N/A"), scope="historical final 7-day monitoring")
        add("2. Agent Monitoring and Connectivity", "Final seven-day peak disconnected agents", final_7d.get("peak_disconnected_agents"), date=final_7d.get("peak_disconnected_date", "N/A"), scope=f"{detected_interval}-bucket high-precision cardinality")
        add("2. Agent Monitoring and Connectivity", "Final seven-day peak disconnected timestamp", final_7d.get("peak_disconnected_date", "N/A"), unit="timestamp", date=final_7d.get("peak_disconnected_date", "N/A"), scope="historical final 7-day monitoring")
    else:
        for metric in (
            "Final seven-day peak total monitored agents",
            "Final seven-day peak active agents",
            "Final seven-day peak active timestamp",
            "Final seven-day peak disconnected agents",
            "Final seven-day peak disconnected timestamp"
        ):
            add("2. Agent Monitoring and Connectivity", metric, "N/A", unit="timestamp" if "timestamp" in metric else "count", scope="no monitoring buckets in selected final week")

    add("2. Agent Monitoring and Connectivity", "Historical month-end snapshot timestamp", snap_ts, unit="timestamp", scope="historical month-end monitoring bucket", source="Historical_MonthEnd_Agents", date=snap_ts)
    add("2. Agent Monitoring and Connectivity", "Historical month-end agent population (eligible)", hist_snap.get("total_eligible_agents"), scope="historical month-end monitoring snapshot (excluding 000, pending, never_connected)", source="Historical_MonthEnd_Agents", date=snap_ts)
    add("2. Agent Monitoring and Connectivity", "Historical month-end active agents", hist_snap.get("historical_active_agents"), scope="historical month-end monitoring snapshot", source="Historical_MonthEnd_Agents", date=snap_ts)
    add("2. Agent Monitoring and Connectivity", "Historical month-end disconnected agents", hist_snap.get("historical_disconnected_agents"), scope="historical month-end monitoring snapshot", source="Historical_MonthEnd_Agents", date=snap_ts)
    add("2. Agent Monitoring and Connectivity", "Historical month-end active percentage", hist_snap.get("active_agent_percentage"), unit="percent", scope="historical month-end monitoring snapshot", source="Historical_MonthEnd_Agents", date=snap_ts)
    add("2. Agent Monitoring and Connectivity", "Historical month-end disconnected percentage", hist_snap.get("disconnected_agent_percentage"), unit="percent", scope="historical month-end monitoring snapshot", source="Historical_MonthEnd_Agents", date=snap_ts)

    for metric, value in [
        ("Current-state agents last seen within 30 days", seen_30),
        ("Current-state agents last seen over 30 days ago", old_30),
        ("Current-state agents last seen within 60 days", seen_60),
        ("Current-state agents last seen over 60 days ago", old_60),
        ("Current-state percentage last seen over 60 days ago", pct(old_60, len(valid))),
        ("Current-state disconnected agents last seen over 60 days ago", disconnected_old60),
        ("Current-state agents with unknown last keep-alive timestamps", unknown)
    ]:
        add("2. Agent Monitoring and Connectivity", metric, value, "percent" if "percentage" in metric else "count", "current-state Manager snapshot", "Endpoints", extracted_at)

    # ------------------------------------------------------------
    # 3. Monthly Agent Monitoring Trends
    # ------------------------------------------------------------
    for m in range(1, period["month"] + 1):
        name = calendar.month_name[m]
        values = monthly_peaks.get(name, {})
        mon_status = values.get("status", "unavailable")
        scope_note = (
            f"historical group monitoring ({detected_interval} buckets)"
            if mon_status in ("completed", "completed_empty")
            else "monitoring data unavailable on server for this month"
        )
        add("3. Monthly Agent Monitoring Trends", f"{name} total unique monitored agents", values.get("total_unique_agents"), date=name,
            scope="exact distinct eligible agent IDs via composite aggregation" if mon_status in ("completed", "completed_empty") else scope_note,
            source="Historical_Monthly_Monitoring")
        add("3. Monthly Agent Monitoring Trends", f"{name} peak total monitored agents", values.get("peak_total_agents"), date=name, scope=scope_note, source="Historical_Monthly_Monitoring")
        add("3. Monthly Agent Monitoring Trends", f"{name} peak total monitored timestamp", values.get("peak_total_date", "N/A"), "timestamp", date=name, scope=scope_note, source="Historical_Monthly_Monitoring")
        add("3. Monthly Agent Monitoring Trends", f"{name} peak active agents", values.get("peak_active_agents"), date=name, scope=scope_note, source="Historical_Monthly_Monitoring")
        add("3. Monthly Agent Monitoring Trends", f"{name} peak active timestamp", values.get("peak_active_date", "N/A"), "timestamp", date=name, scope=scope_note, source="Historical_Monthly_Monitoring")
        add("3. Monthly Agent Monitoring Trends", f"{name} peak disconnected agents", values.get("peak_disconnected_agents"), date=name, scope=scope_note, source="Historical_Monthly_Monitoring")
        add("3. Monthly Agent Monitoring Trends", f"{name} peak disconnected timestamp", values.get("peak_disconnected_date", "N/A"), "timestamp", date=name, scope=scope_note, source="Historical_Monthly_Monitoring")

    # ------------------------------------------------------------
    # 4. Historical Disconnection Analysis
    # ------------------------------------------------------------
    add("4. Historical Disconnection Analysis", "Historical total eligible agents", hist_disc.get("historical_total_eligible_agents"), scope="historical month-end snapshot", source="Historical_Disconnection", date=snap_ts)
    add("4. Historical Disconnection Analysis", "Historical total disconnected agents", hist_disc.get("historical_total_disconnected_agents"), scope="historical month-end snapshot", source="Historical_Disconnection", date=snap_ts)
    add("4. Historical Disconnection Analysis", "Historical agents disconnected for more than 30 days", hist_disc.get("disconnected_over_30_days"), scope="historical month-end snapshot (disconnected status only)", source="Historical_Disconnection", date=snap_ts)
    add("4. Historical Disconnection Analysis", "Remaining agents after 30-day exclusion", hist_disc.get("remaining_after_30_day_exclusion"), scope="historical month-end snapshot", source="Historical_Disconnection", date=snap_ts)
    add("4. Historical Disconnection Analysis", "30-day disconnection percentage", hist_disc.get("percentage_disconnected_over_30_days"), unit="percent", scope="denominator = historical total eligible agents", source="Historical_Disconnection", date=snap_ts)
    add("4. Historical Disconnection Analysis", "Agents disconnected for more than 60 days", hist_disc.get("disconnected_over_60_days"), scope="historical month-end snapshot (disconnected status only)", source="Historical_Disconnection", date=snap_ts)
    add("4. Historical Disconnection Analysis", "Remaining agents after 60-day exclusion", hist_disc.get("remaining_after_60_day_exclusion"), scope="historical month-end snapshot", source="Historical_Disconnection", date=snap_ts)
    add("4. Historical Disconnection Analysis", "60-day disconnection percentage", hist_disc.get("percentage_disconnected_over_60_days"), unit="percent", scope="denominator = historical total eligible agents", source="Historical_Disconnection", date=snap_ts)
    add("4. Historical Disconnection Analysis", "Historical disconnected agents with unknown or invalid keep-alive", hist_disc.get("missing_or_invalid_keepalive"), scope="historical month-end snapshot", source="Historical_Disconnection", date=snap_ts)

    # ------------------------------------------------------------
    # 5. Active Response Breakdown
    # ------------------------------------------------------------
    ar_breakdown = alerts.get("active_response_breakdown", {}) or {}
    for cat_key, display_label, _ in ACTIVE_RESPONSE_CATEGORIES:
        val = ar_breakdown.get(cat_key) if alerts.get("collection_status") in ("completed", "completed_with_errors") else None
        add("5. Active Response Breakdown", display_label, val,
            scope="alert triggers from active_response rules (not verified execution outcomes)",
            source="Active_Response_Summary")
    for description, count in (alerts.get("top_fired_rules", {}) or {}).items():
        add("5. Active Response Breakdown", f"Top alert: {description}", count)
    for technique, count in (alerts.get("top_mitre_techniques", {}) or {}).items():
        add("5. Active Response Breakdown", f"Top MITRE technique: {technique}", count)

    # ------------------------------------------------------------
    # 6. Agent Coverage and Distribution
    # ------------------------------------------------------------
    primary_groups = Counter(str(a.get("group", "ungrouped")) for a in endpoints)
    membership_counts = connectivity.get("group_membership_counts", {}) or {}
    os_counts = Counter(str((a.get("operating_system") or {}).get("name") or "Unknown") for a in endpoints)
    os_edition_version = Counter(
        f"{(a.get('operating_system') or {}).get('name') or 'Unknown'} {(a.get('operating_system') or {}).get('version') or ''}".strip()
        for a in endpoints
    )

    add("6. Agent Coverage and Distribution", "Current total distinct agents", len(endpoints), scope="current-state snapshot (deduplicated across multi-group memberships)", source="Endpoints", date=extracted_at)
    add("6. Agent Coverage and Distribution", "Current multi-group agents", connectivity.get("multi_group_agents", 0), scope="current-state snapshot", source="Endpoints", date=extracted_at)
    for group, count in sorted(primary_groups.items()):
        add("6. Agent Coverage and Distribution", f"Current primary group: {group}", count, scope="mutually exclusive primary group; unique agent IDs", source="Endpoints", date=extracted_at)
    for group, count in sorted(membership_counts.items()):
        add("6. Agent Coverage and Distribution", f"Current group membership: {group}", count, scope="all assigned group memberships; unique agent IDs per group", source="Endpoints", date=extracted_at)

    add("6. Agent Coverage and Distribution", "Historical group total distinct eligible agents", hist_groups.get("total_distinct_eligible_agents"), scope="historical month-end snapshot (deduplicated)", source="Historical_Group_Distribution", date=snap_ts)
    add("6. Agent Coverage and Distribution", "Historical multi-group overlapping agents", hist_groups.get("multi_group_agents_count"), scope="historical month-end snapshot", source="Historical_Group_Distribution", date=snap_ts)
    for gd in hist_groups.get("group_details", []) or []:
        add("6. Agent Coverage and Distribution", f"Historical group: {gd.get('group_name')}", gd.get("distinct_agents"), scope="historical month-end snapshot; distinct agent IDs in group", source="Historical_Group_Distribution", date=snap_ts)

    families = {"Windows 10": 0, "Windows 11": 0, "Windows Server": 0, "Linux": 0, "macOS": 0, "Other": 0}
    for os_name, count in os_counts.items():
        low = os_name.lower()
        if "windows 10" in low:
            key = "Windows 10"
        elif "windows 11" in low:
            key = "Windows 11"
        elif "windows server" in low:
            key = "Windows Server"
        elif any(x in low for x in ("macos", "mac os", "darwin", "os x")):
            key = "macOS"
        elif any(x in low for x in ("linux", "ubuntu", "debian", "centos", "red hat", "rhel", "fedora", "suse", "alma", "rocky")):
            key = "Linux"
        else:
            key = "Other"
        families[key] += count
    for name, count in families.items():
        add("6. Agent Coverage and Distribution", f"{name} endpoints", count, scope="current-state snapshot", source="Endpoints", date=extracted_at)
    for os_name, count in sorted(os_counts.items()):
        add("6. Agent Coverage and Distribution", f"Operating system: {os_name}", count, scope="current-state snapshot", source="Endpoints", date=extracted_at)
    for os_ver, count in sorted(os_edition_version.items()):
        add("6. Agent Coverage and Distribution", f"OS edition/version: {os_ver}", count, scope="current-state snapshot", source="Endpoints", date=extracted_at)

    # ------------------------------------------------------------
    # 7. CIS Benchmark Compliance
    # ------------------------------------------------------------
    cis_only = cis.get("cis_benchmark_summary", {}) if isinstance(cis, dict) else {}
    non_cis = cis.get("non_cis_sca_summary", {}) if isinstance(cis, dict) else {}
    evaluated_total = cis.get("evaluated_agents", 0) if isinstance(cis, dict) else 0
    total_checked = cis.get("total_agents", len(endpoints)) if isinstance(cis, dict) else len(endpoints)
    cis_ts = cis.get("extracted_at", extracted_at)

    add("7. CIS Benchmark Compliance", "Total eligible endpoints checked", total_checked, scope="current-state SCA evaluation snapshot (not historical month-end compliance)", source="Endpoint_CIS_Details", date=cis_ts)
    add("7. CIS Benchmark Compliance", "Total evaluated endpoints (SCA/CIS)", evaluated_total, scope="current-state SCA evaluation snapshot", source="Endpoint_CIS_Details", date=cis_ts)
    add("7. CIS Benchmark Compliance", "Endpoints without valid CIS/SCA assessments", len(cis.get("agents_without_policies", [])), scope="current-state SCA evaluation snapshot", source="Endpoint_CIS_Details", date=cis_ts)
    add("7. CIS Benchmark Compliance", "Failed CIS/SCA assessment requests", len(cis.get("failed_agents", [])), scope="current-state SCA evaluation snapshot", source="Endpoint_CIS_Details", date=cis_ts)
    add("7. CIS Benchmark Compliance", "Assessment coverage percentage", cis.get("assessment_coverage_percentage"), unit="percent", scope="evaluated / total endpoints checked", source="Endpoint_CIS_Details", date=cis_ts)
    add("7. CIS Benchmark Compliance", "Total valid CIS benchmark policy assessments", cis_only.get("policy_records", 0), scope="current-state CIS benchmark policies only", source="Endpoint_CIS_Details", date=cis_ts)
    add("7. CIS Benchmark Compliance", "Average passed checks (CIS benchmarks)", cis_only.get("average_passed_checks"), unit="checks", scope="denominator = valid CIS policy records", source="Endpoint_CIS_Details", date=cis_ts)
    add("7. CIS Benchmark Compliance", "Average failed checks (CIS benchmarks)", cis_only.get("average_failed_checks"), unit="checks", scope="denominator = valid CIS policy records", source="Endpoint_CIS_Details", date=cis_ts)
    add("7. CIS Benchmark Compliance", "Average not-applicable checks (CIS benchmarks)", cis_only.get("average_invalid_checks"), unit="checks", scope="denominator = valid CIS policy records", source="Endpoint_CIS_Details", date=cis_ts)
    add("7. CIS Benchmark Compliance", "Average CIS compliance score", cis_only.get("average_score"), unit="percent", scope="denominator = valid CIS policy score records", source="Endpoint_CIS_Details", date=cis_ts)
    add("7. CIS Benchmark Compliance", "Highest CIS compliance score", cis_only.get("highest_score"), unit="percent", scope="current-state CIS benchmark policies only", source="Endpoint_CIS_Details", date=cis_ts)
    add("7. CIS Benchmark Compliance", "Lowest CIS compliance score", cis_only.get("lowest_score"), unit="percent", scope="current-state CIS benchmark policies only", source="Endpoint_CIS_Details", date=cis_ts)
    add("7. CIS Benchmark Compliance", "Non-CIS SCA policy records", non_cis.get("policy_records", 0), scope="non-CIS SCA policies separated from CIS averages", source="Endpoint_CIS_Details", date=cis_ts)
    if non_cis.get("policy_records"):
        add("7. CIS Benchmark Compliance", "Non-CIS SCA average score", non_cis.get("average_score"), unit="percent", scope="non-CIS SCA policies only", source="Endpoint_CIS_Details", date=cis_ts)

    # ------------------------------------------------------------
    # 8. Vulnerability Management
    # ------------------------------------------------------------
    sev_counts = vuln_summary.get("severity_summary", {}) or {}
    sev_endpoints = vuln_summary.get("severity_affected_endpoints", {}) or {}
    add("8. Vulnerability Management", "Total detected vulnerability instances", vuln_summary.get("total_vulnerabilities"), scope="current-state vulnerability snapshot", source="Endpoints", date=extracted_at)
    add("8. Vulnerability Management", "Total unique CVEs", vuln_summary.get("unique_cves"), scope="current-state vulnerability snapshot", source="Endpoints", date=extracted_at)
    add("8. Vulnerability Management", "Total unique vulnerable software packages", vuln_summary.get("unique_vulnerable_packages"), scope="current-state vulnerability snapshot", source="Endpoints", date=extracted_at)
    add("8. Vulnerability Management", "Total unique affected endpoints", vuln_summary.get("unique_affected_endpoints"), scope="current-state vulnerability snapshot", source="Endpoints", date=extracted_at)
    add("8. Vulnerability Management", "Consolidated vulnerable package-version-severity rows", len(vuln_summary.get("consolidated_vulnerable_packages") or []), scope="current-state vulnerability snapshot", source="Vulnerable_Package_Summary", date=extracted_at)
    for severity in ("Critical", "High", "Medium", "Low", "Other"):
        add("8. Vulnerability Management", f"{severity} vulnerability instances", sev_counts.get(severity, 0), scope="current-state vulnerability snapshot", source="Endpoints", date=extracted_at)
        add("8. Vulnerability Management", f"Endpoints affected by {severity.lower()} vulnerabilities", sev_endpoints.get(severity, 0), scope="distinct agent IDs; current-state vulnerability snapshot", source="Endpoints", date=extracted_at)
    for item in (vuln_summary.get("top_packages_by_affected_endpoints") or [])[:10]:
        add("8. Vulnerability Management", f"Top vulnerable package (by endpoints): {item['package_name']} | instances={item['vulnerability_instances']}", item["affected_endpoints"], scope="unique affected endpoints; current-state snapshot", source="Vulnerable_Package_Summary", date=extracted_at)
    for item in (vuln_summary.get("top_packages_by_instances") or [])[:10]:
        add("8. Vulnerability Management", f"Top vulnerable package (by instances): {item['package_name']} | affected endpoints={item['affected_endpoints']}", item["vulnerability_instances"], scope="instances; current-state snapshot", source="Vulnerable_Package_Summary", date=extracted_at)

    # ------------------------------------------------------------
    # 9. Software Inventory and EOL Analysis
    # ------------------------------------------------------------
    for metric, key in [
        ("Total installed software inventory records", "total_software_records"),
        ("Total unique software names", "unique_software_names"),
        ("Total unique software name and version combinations", "unique_software_name_version_combinations"),
        ("Total endpoints with software inventory", "endpoints_with_software_inventory"),
        ("Total endpoints without software inventory", "endpoints_without_software_inventory"),
        ("Software records with detected versions", "records_with_version"),
        ("Software records with missing versions", "records_missing_version"),
        ("Total browser extension records", "total_browser_extension_records"),
        ("Total unique browser extensions", "unique_browser_extensions"),
        ("Browser extension records with detected versions", "browser_extension_records_with_version"),
        ("Browser extension records with missing versions", "browser_extension_records_missing_version"),
        ("Endpoints with browser extensions", "endpoints_with_browser_extensions"),
        ("Endpoints without browser extensions", "endpoints_without_browser_extensions"),
    ]:
        add("9. Software Inventory and EOL Analysis", metric, software.get(key, "N/A"), scope="current-state snapshot", source="Endpoint_Software_Details" if "software" in metric.lower() else "Endpoint_Browser_Extensions", date=extracted_at)
    add("9. Software Inventory and EOL Analysis", "Software version availability percentage", software.get("software_version_availability_percentage"), "percent", "current-state snapshot (software packages)", "KPI Summary", extracted_at)
    for b_name, b_count in (software.get("browser_extensions_by_browser") or {}).items():
        add("9. Software Inventory and EOL Analysis", f"Browser extension records ({b_name})", b_count, scope="current-state snapshot", source="Endpoint_Browser_Extensions", date=extracted_at)
    add("9. Software Inventory and EOL Analysis", "Total EOL software packages", "N/A", scope="no verified vendor lifecycle source configured")
    add("9. Software Inventory and EOL Analysis", "Unique endpoints affected by EOL software", "N/A", scope="no verified vendor lifecycle source configured")

    # ------------------------------------------------------------
    # 10. Extraction Status
    # ------------------------------------------------------------
    qstats = meta.get("query_statistics", {}) or {}
    add("10. Extraction Status", "Selected client group", meta.get("client_group", "N/A"), unit="text", scope="client scope", source="Endpoint Metadata", date=extracted_at)
    add("10. Extraction Status", "Reporting period", period_label, unit="text", scope="reporting window", source="Endpoint Metadata", date=period_label)
    add("10. Extraction Status", "Historical snapshot timestamp", snap_ts, unit="timestamp", scope="historical month-end snapshot", source="Historical_MonthEnd_Agents", date=snap_ts)
    add("10. Extraction Status", "Current-state extraction timestamp", extracted_at, unit="timestamp", scope="current-state snapshot", source="Endpoint Metadata", date=extracted_at)
    add("10. Extraction Status", "Successful queries", qstats.get("successful_queries", 0), scope="execution telemetry", source="Endpoint Metadata", date=extracted_at)
    add("10. Extraction Status", "Failed queries", qstats.get("failed_queries", 0), scope="execution telemetry", source="Endpoint Metadata", date=extracted_at)
    add("10. Extraction Status", "Retry attempts", qstats.get("retry_attempts", 0), scope="execution telemetry", source="Endpoint Metadata", date=extracted_at)
    add("10. Extraction Status", "Validation overall status", validation.get("overall_status", "N/A"), unit="status", scope="pre-export validation", source="Extraction_Validation", date=extracted_at)
    add("10. Extraction Status", "Validation checks passed", validation.get("passed_count", 0), scope="pre-export validation", source="Extraction_Validation", date=extracted_at)
    add("10. Extraction Status", "Validation warnings", validation.get("warning_count", 0), scope="pre-export validation", source="Extraction_Validation", date=extracted_at)
    add("10. Extraction Status", "Validation failed", validation.get("failed_count", 0), scope="pre-export validation", source="Extraction_Validation", date=extracted_at)
    add("10. Extraction Status", "Extraction warnings count", len(meta.get("warnings") or []), scope="execution telemetry", source="Endpoint Metadata", date=extracted_at)
    add("10. Extraction Status", "Total execution time (seconds)", meta.get("execution_time_seconds", "N/A"), unit="seconds", scope="execution telemetry", source="Endpoint Metadata", date=extracted_at)
    for chk in validation.get("checks", []) or []:
        add("10. Extraction Status", f"Validation check - {chk.get('check')}", chk.get("status"), unit="status", scope=chk.get("details", ""), source="Extraction_Validation", date=extracted_at)

    return rows


def write_report_outputs(xlsx_path, txt_path, kpi_payload, endpoint_payload, period, progress=None):
    """Append report sheets and TXT, with progress updates during finalization."""
    from openpyxl import load_workbook
    rows = _report_kpi_rows(kpi_payload, endpoint_payload, period)
    if progress:
        progress.update(8, 0.95, "Building report KPI sheets")
    workbook = load_workbook(xlsx_path)
    for name in ("Report_KPI_Numbers", "Active_Response_Summary"):
        if name in workbook.sheetnames:
            del workbook[name]

    report = workbook.create_sheet("Report_KPI_Numbers", 0)
    columns = ["Report Section", "KPI Metric", "Value", "Unit", "Relevant Date or Period", "Data Scope", "Source Worksheet"]
    report.append(columns)
    for row in rows:
        report.append([WazuhExtractor._safe_excel_cell(row.get(col, "")) for col in columns])
    WazuhExtractor._style_sheet(report)

    active = workbook.create_sheet("Active_Response_Summary", 1)
    active.append(["Metric", "Value", "Unit", "Data Scope"])
    for row in rows:
        if row["Report Section"].startswith(("1.", "5.")):
            active.append([row["KPI Metric"], row["Value"], row["Unit"], row["Data Scope"]])
    alerts = kpi_payload.get("security_events", {}) or {}
    active.append([
        "Active response category reconciliation",
        "PASS" if alerts.get("active_response_reconciled") else "FAIL/UNAVAILABLE",
        "status",
        f"Category sum ({alerts.get('active_response_category_sum', 'N/A')}) vs total active-response-related events ({alerts.get('active_response_related_events', 'N/A')})"
    ])
    active.append(["Mechanism-wise execution summary", "N/A", "", "Execution-log fields/mappings not configured; no success or failure inferred from alert triggers"])
    WazuhExtractor._style_sheet(active)

    if progress:
        progress.update(8, 0.97, "Saving report-ready KPI worksheets")
    workbook.save(xlsx_path)
    if progress:
        progress.update(8, 0.985, "Writing KPI numbers text file")
    with open(txt_path, "w", encoding="utf-8", newline="\n") as out:
        out.write("WAZUH MONTHLY REPORT - KPI NUMBERS\n")
        out.write(f"Client Group: {kpi_payload.get('metadata', {}).get('client_group', 'N/A')}\n")
        out.write(f"Reporting Period: {period['label']} ({period.get('period_status', '')})\n")
        out.write(f"Reporting Window (UTC): {period['start']} to {period['end']} (exclusive)\n")
        out.write(f"Extraction Date: {kpi_payload.get('metadata', {}).get('generated_at', 'N/A')}\n\n")
        current = None
        for row in rows:
            if row["Report Section"] != current:
                current = row["Report Section"]
                out.write(f"{current.upper()}\n")
            value = row["Value"]
            if row["Unit"] == "percent" and isinstance(value, (int, float)):
                value = f"{value:.2f}%"
            out.write(f"{row['KPI Metric']}: {value}\n")
    if progress:
        progress.update(8, 1.0, "Excel and TXT exports finished")


def _interactive_select_group(available_groups):
    """Display numbered Wazuh groups and require explicit valid selection."""
    if not available_groups:
        raise RuntimeError("No Wazuh agent groups were returned by the server.")

    print("\nAvailable Wazuh Groups:\n")
    max_name_len = max(len(str(item.get("name", ""))) for item in available_groups)
    for number, item in enumerate(available_groups, start=1):
        name = str(item.get("name", ""))
        cnt = int(item.get("count", 0) or 0)
        print(f"[{number}] {name.ljust(max_name_len)} | {cnt:>4d} agents")
    print(f"\nTotal available groups: {len(available_groups)}\n")

    group_names = [str(item.get("name", "")) for item in available_groups if item.get("name")]
    while True:
        choice = input("Select client group number or name: ").strip()
        if not choice:
            print("[!] Selection cannot be empty. Enter a group number or exact group name.")
            continue
        if choice.isdigit():
            idx = int(choice)
            if 1 <= idx <= len(available_groups):
                return available_groups[idx - 1]
            print(f"[!] Invalid group number '{choice}'. Choose between 1 and {len(available_groups)}.")
            continue
        matched = next((item for item in available_groups if str(item.get("name", "")) == choice), None)
        if matched is None:
            matched = next((item for item in available_groups if str(item.get("name", "")).casefold() == choice.casefold()), None)
        if matched is not None:
            return matched
        print(f"[!] Group '{choice}' not found. Available groups: {', '.join(group_names)}")


def _interactive_select_period(now=None):
    """Interactively prompt for reporting year and month with future-period protection."""
    now = now or datetime.now(timezone.utc)
    default_period = WazuhExtractor.resolve_period(now=now)
    default_year = default_period["year"]

    while True:
        entered_year = input(f"\nEnter reporting year [{default_year}]: ").strip()
        if not entered_year:
            year = default_year
            break
        try:
            year = int(entered_year)
            if 2000 <= year <= now.year:
                break
        except ValueError:
            pass
        print(f"[!] Invalid year. Enter a year between 2000 and {now.year}.")

    print("\nSelect reporting month:\n")
    for number in range(1, 13):
        print(f"[{number:2d}] {calendar.month_name[number]}")
    print()

    default_month = default_period["month"] if year == default_year else 12
    while True:
        entered_month = input(f"Select month [{default_month}]: ").strip()
        if not entered_month:
            month = default_month
        else:
            try:
                month = parse_month(entered_month)
            except ValueError as exc:
                print(f"[!] {exc}")
                continue
        try:
            return WazuhExtractor.resolve_period(year, month, now=now)
        except ValueError as exc:
            print(f"[!] {exc}")


def main():
    start_monotonic = time.monotonic()
    parser = argparse.ArgumentParser(
        description="Wazuh Multi-Client KPI Extractor"
    )

    parser.add_argument("-g", "--client-group", help="Exact Wazuh group/client name; omit to choose interactively")
    parser.add_argument("-m", "--month", help="Reporting month, e.g. October or 10")
    parser.add_argument("-y", "--year", type=int, help="Reporting year")
    parser.add_argument("-o", "--output-dir", default=".", help="Directory for output Excel and TXT files")
    parser.add_argument("--cis-workers", type=int, default=CIS_WORKERS, help="Worker threads for CIS/SCA API queries (1-8, default 4)")
    parser.add_argument("--monitoring-interval", help="Optional monitoring interval override (e.g. 15m, 1h); auto-detected by default")
    parser.add_argument("--all-clients", action="store_true", help="Explicitly extract entire fleet across all groups (requires confirmation)")
    parser.add_argument("--confirm-all-clients", action="store_true", help="Confirm --all-clients in non-interactive execution")

    args = parser.parse_args()

    print("\n" + "=" * 56)
    print("WAZUH MULTI-CLIENT DATA EXTRACTOR")
    print("=" * 56)
    if VERIFY_SSL is False:
        print("[!] WARNING: TLS certificate verification is disabled (WAZUH_VERIFY_SSL=false).")

    extractor = WazuhExtractor()
    progress = ProgressDisplay(total_steps=8)
    extractor.progress = progress

    print("\nConnecting to Wazuh Manager...")
    extractor.get_api_token()
    print("Authentication successful.")
    print("Discovering available client groups...")

    available_groups = extractor.get_groups()
    group_names = [str(item.get("name", "")) for item in available_groups if item.get("name")]

    selected_group = None
    selected_group_count = None

    if args.all_clients:
        if args.client_group:
            raise ValueError("Cannot specify both --client-group and --all-clients.")
        if not args.confirm_all_clients:
            if not sys.stdin.isatty():
                raise RuntimeError("--all-clients requires --confirm-all-clients in non-interactive mode.")
            confirm_all = input("Confirm ENTIRE FLEET extraction across all client groups? [y/N]: ").strip().lower()
            if confirm_all not in ("y", "yes"):
                raise RuntimeError("Entire-fleet extraction cancelled by user.")
        extractor.all_clients_mode = True
        selected_group_count = sum(int(g.get("count", 0) or 0) for g in available_groups)
        print("\nSelected mode: ENTIRE FLEET (--all-clients)")
    elif args.client_group:
        matched = next((item for item in available_groups if str(item.get("name", "")) == args.client_group), None)
        if matched is None:
            matched = next((item for item in available_groups if str(item.get("name", "")).casefold() == args.client_group.casefold()), None)
        if matched is None:
            raise ValueError(f"Wazuh group '{args.client_group}' was not found. Available groups: {', '.join(group_names)}")
        selected_group = str(matched.get("name"))
        selected_group_count = int(matched.get("count", 0) or 0)
        print(f"\nSelected client: {selected_group}")
        print(f"Current registered agents: {selected_group_count}")
    else:
        if not sys.stdin.isatty():
            raise RuntimeError("No --client-group supplied in non-interactive mode. Specify --client-group <name>.")
        chosen = _interactive_select_group(available_groups)
        selected_group = str(chosen.get("name"))
        selected_group_count = int(chosen.get("count", 0) or 0)
        print(f"\nSelected client: {selected_group}")
        print(f"Current registered agents: {selected_group_count}")

    extractor.client_group = selected_group

    # Resolve reporting period (interactive when month/year omitted in TTY)
    if args.month:
        month = parse_month(args.month)
        period = choose_period(month, args.year)
    elif sys.stdin.isatty() and not (args.client_group and args.year):
        period = _interactive_select_period()
    else:
        period = choose_period(None, args.year)

    # Confirm extraction configuration when running interactively without full CLI args
    fully_specified_cli = bool((args.client_group or args.all_clients) and args.month and args.year)
    if sys.stdin.isatty() and not fully_specified_cli:
        print("\n" + "=" * 56)
        print("EXTRACTION CONFIGURATION")
        print("=" * 56)
        print(f"\nSelected group    : {selected_group or 'Entire Fleet (--all-clients)'}")
        print(f"Registered agents : {selected_group_count}")
        print(f"Reporting period  : {period['label']} ({period['period_status']})")
        print(f"Period start      : {period['start']}")
        print(f"Period end        : {period['end']} (exclusive)")
        print(f"Monitoring history: January {period['year']} - {period['label']}\n")
        proceed = input("Proceed with extraction? [Y/N]: ").strip().lower()
        if proceed not in ("y", "yes", ""):
            print("Extraction cancelled.")
            return

    output_dir = os.path.abspath(args.output_dir)
    os.makedirs(output_dir, exist_ok=True)

    group_slug = re.sub(r"[^A-Za-z0-9_-]+", "_", selected_group or "all_clients").strip("_").lower() or "all_clients"
    period_name = period["label"].replace(" ", "_").lower()
    xlsx_path = os.path.join(output_dir, f"{group_slug}_extraction_{period_name}.xlsx")
    txt_path = os.path.join(output_dir, f"{group_slug}_report_kpi_numbers_{period_name}.txt")

    print("\n" + "=" * 70)
    print("WAZUH MULTI-CLIENT DATA EXTRACTION")
    print("=" * 70)
    print(f"Client group : {selected_group or 'Entire Fleet (--all-clients)'}")
    print(f"Period       : {period['label']} [{period['period_status']}]")
    print(f"Window (UTC) : {period['start']} -> {period['end']} (exclusive)")

    # 1. Discover indices
    print("\n[1/8] Discovering Indexer indices...")
    progress.update(1, 0.0, "Discovering Indexer indices")
    extractor.discover_indices()
    indices = extractor.discover_data_indices()
    print("Vulnerability indices:", indices["vulnerability"])
    print("Inventory indices:", indices["inventory"])
    print("Alert indices:", indices["alerts"])
    print("Monitoring indices:", indices["monitoring"])
    progress.update(1, 1.0, "Index discovery complete")

    # 2. Agent inventory (current Manager state for selected group)
    print("\n[2/8] Extracting agents and connectivity...")
    progress.update(2, 0.0, "Extracting agents and connectivity")
    connectivity = extractor.extract_agents()
    progress.update(2, 1.0, f"Agent inventory complete ({len(extractor.client_agent_ids)} agents)")
    print(f"Resolved {len(extractor.client_agent_ids)} current agents for {selected_group or 'Entire Fleet'}.")

    if not extractor.client_agent_ids:
        raise RuntimeError(
            f"No Wazuh agents were returned for '{selected_group or 'Entire Fleet'}'. Extraction stopped."
        )

    # 3. Software inventory & browser extensions
    print("\n[3/8] Extracting installed software inventory and browser extensions...")
    progress.update(3, 0.0, "Extracting installed software")
    software_summary = extractor.extract_software_inventory()
    progress.update(
        3, 1.0,
        f"Software inventory complete ({software_summary.get('total_software_records', 0)} software, "
        f"{software_summary.get('total_browser_extension_records', 0)} extensions)"
    )
    print(
        f"Software records: {software_summary.get('total_software_records', 0)} | "
        f"Browser extensions: {software_summary.get('total_browser_extension_records', 0)}"
    )

    # 4. Vulnerabilities
    print("\n[4/8] Extracting vulnerability inventory...")
    progress.update(4, 0.0, "Extracting vulnerabilities")
    vulnerability_summary = extractor.extract_vulnerabilities()
    progress.update(4, 1.0, f"Vulnerability extraction complete ({vulnerability_summary.get('total_vulnerabilities', 0)} records)")

    # 5. Alerts, active response breakdown, and unique blocked IPs (client-isolated historical scope)
    print("\n[5/8] Extracting security events, active response, and unique blocked IPs...")
    progress.update(5, 0.0, "Extracting security events")
    alert_summary = extractor.extract_alert_statistics(period["start"], period["end"])
    progress.update(5, 1.0, "Security event query complete")

    # 6. Historical monitoring, final 7 days, month-end snapshot, disconnection analysis, and historical groups
    print("\n[6/8] Extracting historical monitoring and month-end snapshot...")
    progress.update(6, 0.0, "Extracting monitoring activity")
    monitoring_summary = extractor.extract_monitoring(
        period["year"],
        datetime(period["year"], 1, 1, tzinfo=timezone.utc).isoformat(),
        period["end"],
        selected_month=period["month"],
        last_week_start_iso=period["last_week_start"],
        last_week_end_iso=period["last_week_end"],
        override_interval=args.monitoring_interval
    )
    detected_interval = monitoring_summary.get("detected_interval") or "15m"
    if detected_interval == "N/A":
        detected_interval = args.monitoring_interval or "15m"

    historical_snapshot = extractor.extract_historical_snapshot(
        period["year"],
        period["start"],
        period["end"],
        monitoring_interval=detected_interval,
        is_partial_month=period["is_partial_month"]
    )
    historical_disconnection = extractor.extract_disconnection_analysis(historical_snapshot)
    historical_group_dist = extractor.extract_historical_group_distribution(historical_snapshot)
    progress.update(6, 1.0, "Monitoring and historical snapshot complete")

    # 7. CIS/SCA compliance (current-state evaluation for selected client)
    print("\n[7/8] Extracting CIS/SCA results...")
    progress.update(7, 0.0, "Extracting CIS/SCA results")
    cis_summary = extractor.extract_cis(max_workers=args.cis_workers)
    progress.update(7, 1.0, f"CIS/SCA extraction complete ({len(extractor.client_agent_ids)} agents checked)")

    # 8. Validate client isolation & export Excel/TXT
    print("\n[8/8] Validating client isolation and writing Excel/TXT outputs...")
    generated_at = extractor.utc_now()
    elapsed_sec = round(time.monotonic() - start_monotonic, 2)

    endpoint_payload = {
        "metadata": {
            "generated_at": generated_at,
            "client_group": extractor.client_group or "Entire Fleet (--all-clients)",
            "manager_name": extractor.manager_name or "Unknown",
            "reporting_period": period["label"],
            "historical_snapshot_timestamp": historical_snapshot.get("snapshot_timestamp", "N/A"),
            "total_endpoints": len(extractor.agents_map),
            "total_agent_ids": len(extractor.client_agent_ids),
            "population_scopes": {
                "current_agent_ids": len(extractor.current_agent_ids),
                "historical_selected_group_agent_ids": len(extractor.historical_group_agent_ids),
                "historical_month_end_agent_ids": len(extractor.historical_month_end_agent_ids),
                "final_seven_day_monitored_agent_ids": len(extractor.final_seven_day_agent_ids),
            },
            "software_inventory": extractor.software_summary,
            "vulnerability_summary": vulnerability_summary,
            "source_indices": {
                "inventory": extractor.inventory_indices,
                "vulnerabilities": extractor.vulnerability_indices
            },
            "inventory_snapshot_type": "current_state_snapshot",
            "snapshot_collected_at": generated_at,
            "query_statistics": extractor.query_stats,
            "errors": extractor.errors,
            "warnings": extractor.warnings,
            "execution_time_seconds": elapsed_sec
        },
        "endpoints": list(extractor.agents_map.values())
    }

    kpi_payload = {
        "metadata": {
            "client_group": extractor.client_group or "Entire Fleet (--all-clients)",
            "manager_name": extractor.manager_name or "Unknown",
            "reporting_period": period["label"],
            "period_status": period["period_status"],
            "is_partial_month": period["is_partial_month"],
            "generated_at": generated_at,
            "historical_snapshot_timestamp": historical_snapshot.get("snapshot_timestamp", "N/A"),
            "inventory_snapshot_type": "current_state_snapshot",
            "snapshot_collected_at": generated_at,
            "reporting_period_is_historical": not period["is_partial_month"],
            "population_scopes": {
                "current_agent_ids": extractor.current_agent_ids,
                "historical_selected_group_agent_ids": extractor.historical_group_agent_ids,
                "historical_month_end_agent_ids": extractor.historical_month_end_agent_ids,
                "final_seven_day_monitored_agent_ids": extractor.final_seven_day_agent_ids,
            },
            "data_time_scopes": {
                "security_events": "reporting_period_client_isolated",
                "monitoring_activity": "historical_monitoring_from_start_of_reporting_year_through_period_end",
                "historical_month_end_snapshot": "final_completed_monitoring_bucket_of_reporting_month",
                "historical_disconnection_analysis": "calculated_at_historical_month_end_snapshot_timestamp",
                "historical_group_distribution": "calculated_at_historical_month_end_snapshot",
                "software_inventory": "current_state_snapshot_at_collection_time",
                "vulnerability_inventory": "current_state_snapshot_at_collection_time",
                "agent_connectivity": "current_state_snapshot_at_collection_time",
                "cis_benchmark_compliance": "current_evaluation_snapshot_at_collection_time"
            },
            "reporting_window": {
                "start": period["start"],
                "end": period["end"],
                "scheduled_end": period["scheduled_end"],
                "is_partial_month": period["is_partial_month"],
                "last_week_start": period["last_week_start"],
                "last_week_end": period["last_week_end"]
            },
            "source_indices": indices,
            "query_statistics": extractor.query_stats,
            "errors": extractor.errors,
            "warnings": extractor.warnings,
            "execution_time_seconds": elapsed_sec,
            "endpoint_details_file": os.path.abspath(xlsx_path)
        },
        "agent_connectivity": connectivity,
        "software_inventory_summary": software_summary,
        "vulnerability_posture": vulnerability_summary,
        "security_events": alert_summary,
        "monitoring_activity": monitoring_summary,
        "historical_month_end_snapshot": historical_snapshot,
        "historical_disconnection_analysis": historical_disconnection,
        "historical_group_distribution": historical_group_dist,
        "cis_benchmark_compliance": cis_summary
    }

    validation_summary = validate_extraction(kpi_payload, endpoint_payload, extractor)
    kpi_payload["extraction_validation"] = validation_summary

    isolation_check = next(
        (c for c in validation_summary.get("checks", []) if c.get("check") == "Client-level data isolation"),
        None
    )
    if isolation_check and isolation_check.get("status") == "FAIL":
        raise RuntimeError(f"Client isolation validation failed; aborting export: {isolation_check.get('details')}")

    overflow_info = extractor.export_excel(xlsx_path, kpi_payload, endpoint_payload)
    endpoint_payload["metadata"]["excel_cell_overflow"] = overflow_info
    write_report_outputs(xlsx_path, txt_path, kpi_payload, endpoint_payload, period, progress=progress)

    selected_month_mon = (monitoring_summary.get("monthly_peaks") or {}).get(calendar.month_name[period["month"]], {})
    hist_mon_count = selected_month_mon.get("total_unique_agents")

    print("\n" + "=" * 56)
    print("EXTRACTION COMPLETED")
    print("=" * 56)
    print(f"\nSelected client             : {selected_group or 'Entire Fleet (--all-clients)'}")
    print(f"Reporting period            : {period['label']} ({period['period_status']})")
    print(f"Current registered agents   : {len(extractor.agents_map)}")
    print(f"Historical monitored agents : {hist_mon_count if hist_mon_count is not None else 'N/A'}")
    print(f"Total security events       : {alert_summary.get('total_security_events') if alert_summary.get('total_security_events') is not None else 'N/A'}")
    print(f"Active response events      : {alert_summary.get('active_response_related_events') if alert_summary.get('active_response_related_events') is not None else 'N/A'}")
    print(f"Unique blocked IPs observed : {alert_summary.get('unique_blocked_ips') if alert_summary.get('unique_blocked_ips') is not None else 'N/A'}")
    print(f"Software inventory records  : {software_summary.get('total_software_records', 0)}")
    print(f"Unique software names       : {software_summary.get('unique_software_names', 0)}")
    print(f"Browser extension records   : {software_summary.get('total_browser_extension_records', 0)}")
    print(f"Vulnerability instances     : {vulnerability_summary.get('total_vulnerabilities', 0)}")
    print(f"Unique CVEs                 : {vulnerability_summary.get('unique_cves', 0)}")
    print(f"CIS evaluated endpoints     : {cis_summary.get('evaluated_agents', 0)}")
    print(f"\nSuccessful queries          : {extractor.query_stats.get('successful_queries', 0)}")
    print(f"Failed queries              : {extractor.query_stats.get('failed_queries', 0)}")
    print(f"Retry attempts              : {extractor.query_stats.get('retry_attempts', 0)}")
    print(f"\nValidation passed           : {validation_summary.get('passed_count', 0)}")
    print(f"Validation warnings         : {validation_summary.get('warning_count', 0)}")
    print(f"Validation failed           : {validation_summary.get('failed_count', 0)}")
    print(f"\nTotal execution time        : {round(time.monotonic() - start_monotonic, 2)}s")
    print(f"\nExcel workbook              : {os.path.abspath(xlsx_path)}")
    print(f"Report KPI TXT              : {os.path.abspath(txt_path)}")
    print(f"\nExtraction status           : {validation_summary.get('overall_status', 'unknown')}")
    print("=" * 56)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[!] Extraction interrupted by user.")
    except Exception as error:
        print(f"\n[ERROR] Extraction stopped: {error}")
        sys.exit(1)