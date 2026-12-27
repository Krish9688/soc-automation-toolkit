import os
import argparse
import calendar
import getpass
import ipaddress
import statistics
import threading
import time

from datetime import datetime, timezone, timedelta
from concurrent.futures import ThreadPoolExecutor
from collections import Counter
from pathlib import Path

import requests
import urllib3

from openpyxl import Workbook
from openpyxl.styles import Font, PatternFill, Alignment
from openpyxl.utils import get_column_letter


# ============================================================
# REGIONAL KPI EXTRACTOR
# FINAL CONSOLIDATED VERSION
#
# Includes:
#   Security Events
#   Active Response
#   Unique Blocked IPs
#   Unique Source IPs
#   Agent Monitoring
#   Monthly Agent History
#   Historical Disconnection Analysis
#   Regional Coverage
#   CIS Compliance
#
# Excludes:
#   Vulnerability Inventory
#   Software Inventory
#   Browser Inventory
#   EOL Packages
#   Server Storage
#   Individual Agent and IP Exports
# ============================================================


# ============================================================
# 1. CONFIGURATION
# ============================================================

INDEXER_URL = os.getenv(
    "WAZUH_INDEXER_URL",
    ""
).rstrip("/")

API_URL = os.getenv(
    "WAZUH_API_URL",
    ""
).rstrip("/")

INDEXER_USER = os.getenv("WAZUH_INDEXER_USER", "")
API_USER = os.getenv("WAZUH_API_USER", "")

INDEXER_PASS = os.getenv("WAZUH_INDEXER_PASS", "")
API_PASS = os.getenv("WAZUH_API_PASS", "")

VERIFY_SSL = os.getenv(
    "WAZUH_VERIFY_SSL", "true"
).lower() == "true"

VERIFY_SSL = os.getenv(
    "WAZUH_CA_BUNDLE"
) or VERIFY_SSL

if VERIFY_SSL is False:
    urllib3.disable_warnings(
        urllib3.exceptions.InsecureRequestWarning
    )

UTC = timezone.utc

ALERT_INDEX = "wazuh-alerts-4.x-*"
MONITOR_INDEX = "wazuh-monitoring-*"

TIMEOUT = 180
COMPOSITE_SIZE = 1000
API_PAGE_SIZE = 500
CIS_WORKERS = 4
MAX_RETRIES = 3

MONITOR_INTERVAL = "15m"

ELIGIBLE_STATUSES = {
    "active",
    "disconnected"
}

FIREWALL_RULE = (
    "Host Blocked by firewall-drop Active Response"
)

HOST_DENY_RULE = (
    "Host Blocked by host-deny Active Response"
)

NETSH_RULE = (
    "Active response: active-response/bin/netsh.exe - add"
)

BLOCK_RULES = [
    FIREWALL_RULE,
    HOST_DENY_RULE,
    NETSH_RULE
]

EMBEDDED_IP_FIELD = "data.parameters.alert.data.srcip"
DIRECT_IP_FIELD = "data.srcip"

# Expanded geographical group mapping.
# Matching is case-insensitive and exact.

REGION_GROUPS = {
    "Region A": {
        "client-region-a",
        "client-region-a-archive"
    },

    "Region B": {
        "client-region-b",
        "client-region-b-team-1"
    },

    "Region C": {
        "client-region-c",
        "client-region-c-office"
    }
}

# Archived and deleted-group agents remain eligible
# if their status is active or disconnected.
#
# Ambiguous regional memberships are assigned to Others.


# ============================================================
# 2. GENERAL HELPERS
# ============================================================

def log(message=""):
    print(message, flush=True)


def iso(dt):
    return dt.astimezone(UTC).isoformat()


def parse_date(value):

    if not value:
        return None

    try:
        dt = datetime.fromisoformat(
            str(value).replace("Z", "+00:00")
        )

        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)

        return dt.astimezone(UTC)

    except (ValueError, TypeError):
        return None


def month_start(year, month):
    return datetime(year, month, 1, tzinfo=UTC)


def next_month(year, month):

    if month == 12:
        return datetime(year + 1, 1, 1, tzinfo=UTC)

    return datetime(year, month + 1, 1, tzinfo=UTC)


def floor_15_minutes(dt):

    return dt.replace(
        minute=(dt.minute // 15) * 15,
        second=0,
        microsecond=0
    )


def date_filter(start, end):

    return {
        "range": {
            "timestamp": {
                "gte": iso(start),
                "lt": iso(end)
            }
        }
    }


def and_filter(*filters):

    return {
        "bool": {
            "filter": list(filters)
        }
    }


def cardinality(field):

    return {
        "cardinality": {
            "field": field,
            "precision_threshold": 40000
        }
    }


def fmt(value):

    if value is None:
        return "N/A"

    if isinstance(value, int):
        return f"{value:,}"

    if isinstance(value, float):
        return f"{value:,.3f}".rstrip("0").rstrip(".")

    return str(value)


def numeric(value):

    try:
        return float(value)

    except (ValueError, TypeError):
        return None


def normalize_ip(value):

    try:
        address = ipaddress.ip_address(
            str(value).strip()
        )

        if isinstance(address, ipaddress.IPv6Address):
            if address.ipv4_mapped:
                address = address.ipv4_mapped

        return str(address)

    except ValueError:
        return None


def normalize_groups(groups):

    if not groups:
        return set()

    if isinstance(groups, str):
        groups = [groups]

    return {
        str(group).strip().lower()
        for group in groups
        if group
    }


def alert_indices(start, end):

    patterns = []

    cursor = month_start(start.year, start.month)

    while cursor < end:

        patterns.append(
            f"wazuh-alerts-4.x-"
            f"{cursor.year}.{cursor.month:02d}.*"
        )

        cursor = next_month(
            cursor.year,
            cursor.month
        )

    return ",".join(patterns)


def exact_hits(result):

    total = result["hits"]["total"]

    if isinstance(total, int):
        return total

    if total.get("relation") != "eq":
        raise RuntimeError(
            "Indexer did not return an exact document count."
        )

    return total["value"]


# ============================================================
# 3. INTERACTIVE REPORTING PERIOD
# ============================================================

def select_period(args):

    now = datetime.now(UTC)

    year = args.year
    month = args.month

    if year is None:

        while True:

            try:
                entered = input(
                    f"Enter reporting year [{now.year}]: "
                ).strip()

                year = int(entered or now.year)

                if 2000 <= year <= now.year:
                    break

            except ValueError:
                pass

            log("Invalid year. Try again.")

    if not 2000 <= year <= now.year:
        raise ValueError("Invalid reporting year.")

    if month is None:

        log("\nSelect reporting month:\n")

        for number in range(1, 13):

            log(
                f"{number:2d}. "
                f"{calendar.month_name[number]}"
            )

        while True:

            try:
                month = int(
                    input("\nEnter month number: ")
                )

                if 1 <= month <= 12:

                    if year == now.year and month > now.month:
                        log("Future months are not allowed.")
                        continue

                    break

            except ValueError:
                pass

            log("Invalid month. Try again.")

    start = month_start(year, month)

    if start > now:
        raise ValueError(
            "Future reporting period is not allowed."
        )

    scheduled_end = next_month(year, month)

    end = min(scheduled_end, now)

    monitoring_start = max(
        start,
        end - timedelta(days=7)
    )

    return {
        "year": year,
        "month": month,
        "start": start,
        "end": end,
        "monitoring_start": monitoring_start,
        "partial_month": end < scheduled_end
    }


# ============================================================
# 4. WAZUH CONNECTION CLIENT
# ============================================================

class WazuhClient:

    def __init__(self):

        if not all((INDEXER_URL, API_URL, INDEXER_USER, API_USER)):
            raise RuntimeError(
                "Set WAZUH_INDEXER_URL, WAZUH_API_URL, "
                "WAZUH_INDEXER_USER and WAZUH_API_USER first."
            )

        self.indexer_password = (
            INDEXER_PASS
            or getpass.getpass("Indexer password: ")
        )

        self.api_password = (
            API_PASS
            or getpass.getpass("Manager API password: ")
        )

        self.local = threading.local()

        self.token = None

        self.token_lock = threading.Lock()
        self.stats_lock = threading.Lock()

        self.successful_queries = 0
        self.failed_queries = 0
        self.retry_attempts = 0

        self.errors = []

    def session(self):

        if not hasattr(self.local, "session"):

            self.local.session = requests.Session()

        return self.local.session

    def record_success(self):

        with self.stats_lock:
            self.successful_queries += 1

    def record_failure(self, message):

        with self.stats_lock:

            self.failed_queries += 1
            self.errors.append(str(message))

    def record_retry(self):

        with self.stats_lock:
            self.retry_attempts += 1

    def search(self, index, body):

        url = f"{INDEXER_URL}/{index}/_search"

        params = {
            "allow_partial_search_results": "false",
            "allow_no_indices": "false",
            "ignore_unavailable": "false"
        }

        last_error = None

        for attempt in range(MAX_RETRIES):

            try:

                response = self.session().post(
                    url,
                    params=params,
                    json=body,
                    auth=(
                        INDEXER_USER,
                        self.indexer_password
                    ),
                    verify=VERIFY_SSL,
                    timeout=TIMEOUT
                )

                response.raise_for_status()

                result = response.json()

                if result.get("timed_out"):
                    raise RuntimeError(
                        "Indexer query timed out."
                    )

                failed_shards = result.get(
                    "_shards", {}
                ).get("failed", 0)

                if failed_shards:
                    raise RuntimeError(
                        f"{failed_shards} failed shards."
                    )

                self.record_success()

                return result

            except Exception as exc:

                last_error = exc

                # Do not repeatedly retry invalid queries
                # or authentication/authorization errors.

                if isinstance(exc, requests.HTTPError):

                    status = (
                        exc.response.status_code
                        if exc.response is not None
                        else None
                    )

                    if status in {400, 401, 403, 404}:
                        break

                if attempt < MAX_RETRIES - 1:

                    self.record_retry()
                    time.sleep(2 ** attempt)

        message = (
            f"Indexer search failed: "
            f"{index}: {last_error}"
        )

        self.record_failure(message)

        raise RuntimeError(message)

    def authenticate(self, force=False):

        with self.token_lock:

            if self.token and not force:
                return self.token

            response = self.session().post(
                f"{API_URL}/security/user/authenticate",
                auth=(
                    API_USER,
                    self.api_password
                ),
                verify=VERIFY_SSL,
                timeout=TIMEOUT
            )

            response.raise_for_status()

            self.token = response.json()["data"]["token"]

            return self.token

    def manager_get(self, endpoint, params=None):

        last_error = None

        for attempt in range(MAX_RETRIES):

            try:

                token = self.authenticate()

                response = self.session().get(
                    f"{API_URL}/{endpoint.lstrip('/')}",
                    params=params,
                    headers={
                        "Authorization": f"Bearer {token}"
                    },
                    verify=VERIFY_SSL,
                    timeout=TIMEOUT
                )

                if response.status_code == 401:

                    self.authenticate(force=True)

                    raise RuntimeError(
                        "Manager token refreshed."
                    )

                response.raise_for_status()

                result = response.json()

                if result.get("error", 0):

                    raise RuntimeError(
                        result.get(
                            "message",
                            "Manager API error."
                        )
                    )

                failed_items = result.get(
                    "data", {}
                ).get("total_failed_items", 0)

                if failed_items:

                    raise RuntimeError(
                        "Manager returned failed items."
                    )

                self.record_success()

                return result

            except Exception as exc:

                last_error = exc

                if isinstance(exc, requests.HTTPError):

                    status = (
                        exc.response.status_code
                        if exc.response is not None
                        else None
                    )

                    if status in {400, 403, 404}:
                        break

                if attempt < MAX_RETRIES - 1:

                    self.record_retry()
                    time.sleep(2 ** attempt)

        message = (
            f"Manager API failed: "
            f"{endpoint}: {last_error}"
        )

        self.record_failure(message)

        raise RuntimeError(message)

    def manager_pages(self, endpoint, params=None):

        offset = 0

        while True:

            query = dict(params or {})

            query.update({
                "offset": offset,
                "limit": API_PAGE_SIZE
            })

            result = self.manager_get(
                endpoint,
                query
            )

            data = result["data"]

            items = data.get(
                "affected_items", []
            )

            total = data.get(
                "total_affected_items",
                len(items)
            )

            for item in items:
                yield item

            offset += len(items)

            if offset >= total:
                break

            if not items:

                raise RuntimeError(
                    f"Incomplete API pagination: {endpoint}"
                )

    def composite_values(
        self,
        index,
        query,
        field,
        show_progress=True
    ):

        after = None
        page = 0

        while True:

            composite = {
                "size": COMPOSITE_SIZE,
                "sources": [
                    {
                        "value": {
                            "terms": {
                                "field": field
                            }
                        }
                    }
                ]
            }

            if after:
                composite["after"] = after

            result = self.search(
                index,
                {
                    "size": 0,
                    "track_total_hits": False,
                    "query": query,
                    "aggs": {
                        "values": {
                            "composite": composite
                        }
                    }
                }
            )

            aggregation = result["aggregations"]["values"]

            buckets = aggregation.get("buckets", [])

            if not buckets:
                break

            page += 1

            if show_progress:

                log(
                    f"    {field}: "
                    f"page {page}, "
                    f"{len(buckets):,} values"
                )

            for bucket in buckets:
                yield bucket["key"]["value"]

            new_after = aggregation.get("after_key")

            if not new_after:
                break

            if new_after == after:

                raise RuntimeError(
                    "Composite pagination did not advance."
                )

            after = new_after

    def test_indexer(self, index):

        self.search(
            index,
            {
                "size": 0,
                "track_total_hits": False
            }
        )

        log("    Indexer connection successful.")

    def test_manager(self):

        self.authenticate()

        log("    Manager authentication successful.")


# ============================================================
# 5. SECURITY EVENTS AND ACTIVE RESPONSE
# ============================================================

def active_response_filter():

    return {
        "bool": {
            "should": [
                {
                    "term": {
                        "rule.groups": "active_response"
                    }
                },
                {
                    "wildcard": {
                        "rule.description": {
                            "value": "*active response*",
                            "case_insensitive": True
                        }
                    }
                },
                {
                    "terms": {
                        "rule.description": BLOCK_RULES
                    }
                }
            ],
            "minimum_should_match": 1
        }
    }


def extract_alert_statistics(client, start, end):

    index = alert_indices(start, end)

    result = client.search(
        index,
        {
            "size": 0,
            "track_total_hits": True,
            "query": date_filter(start, end),
            "aggs": {
                "responses": {
                    "filter": active_response_filter(),
                    "aggs": {
                        "categories": {
                            "filters": {
                                "filters": {
                                    "firewall": {
                                        "term": {
                                            "rule.description":
                                                FIREWALL_RULE
                                        }
                                    },
                                    "host_deny": {
                                        "term": {
                                            "rule.description":
                                                HOST_DENY_RULE
                                        }
                                    },
                                    "netsh": {
                                        "term": {
                                            "rule.description":
                                                NETSH_RULE
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    )

    total_events = exact_hits(result)

    response = result["aggregations"]["responses"]

    total_responses = response["doc_count"]

    categories = response["categories"]["buckets"]

    firewall = categories["firewall"]["doc_count"]

    host_deny = categories["host_deny"]["doc_count"]

    netsh = categories["netsh"]["doc_count"]

    other = (
        total_responses
        - firewall
        - host_deny
        - netsh
    )

    if other < 0:

        raise RuntimeError(
            "Invalid active response category totals."
        )

    data = {
        "security_events": total_events,
        "response_actions": total_responses,
        "firewall_drop": firewall,
        "host_deny": host_deny,
        "netsh": netsh,
        "other_actions": other
    }

    for key, value in data.items():

        log(
            f"    {key.replace('_', ' ').title()}: "
            f"{value:,}"
        )

    return data


# ============================================================
# 6. EXACT UNIQUE BLOCKED IPS
# ============================================================

def extract_blocked_ips(client, start, end):

    index = alert_indices(start, end)

    query = and_filter(
        date_filter(start, end),
        {
            "terms": {
                "rule.description": BLOCK_RULES
            }
        }
    )

    coverage_result = client.search(
        index,
        {
            "size": 0,
            "track_total_hits": True,
            "query": query,
            "aggs": {
                "coverage": {
                    "filters": {
                        "filters": {
                            "embedded": {
                                "exists": {
                                    "field": EMBEDDED_IP_FIELD
                                }
                            },
                            "direct": {
                                "exists": {
                                    "field": DIRECT_IP_FIELD
                                }
                            },
                            "missing": {
                                "bool": {
                                    "must_not": [
                                        {
                                            "exists": {
                                                "field":
                                                    EMBEDDED_IP_FIELD
                                            }
                                        },
                                        {
                                            "exists": {
                                                "field":
                                                    DIRECT_IP_FIELD
                                            }
                                        }
                                    ]
                                }
                            }
                        }
                    }
                }
            }
        }
    )

    total_alerts = exact_hits(coverage_result)

    coverage = coverage_result["aggregations"][
        "coverage"
    ]["buckets"]

    embedded_count = coverage["embedded"]["doc_count"]

    direct_count = coverage["direct"]["doc_count"]

    missing_count = coverage["missing"]["doc_count"]

    unique_ips = set()

    invalid_values = 0

    # Embedded IP is authoritative when present.
    # Direct IP is used only when embedded IP is absent.

    extraction_fields = [
        (
            EMBEDDED_IP_FIELD,
            query
        ),
        (
            DIRECT_IP_FIELD,
            and_filter(
                query,
                {
                    "bool": {
                        "must_not": [
                            {
                                "exists": {
                                    "field": EMBEDDED_IP_FIELD
                                }
                            }
                        ]
                    }
                }
            )
        )
    ]

    for field, field_query in extraction_fields:

        log(f"    Extracting IP field: {field}")

        for value in client.composite_values(
            index,
            field_query,
            field
        ):

            normalized = normalize_ip(value)

            if normalized is None:

                invalid_values += 1
                continue

            unique_ips.add(normalized)

    count = len(unique_ips)

    coverage_pct = (
        (total_alerts - missing_count)
        / total_alerts * 100
        if total_alerts
        else None
    )

    log(f"    Blocking alerts: {total_alerts:,}")

    log(f"    Embedded IP present: {embedded_count:,}")

    log(f"    Direct IP present: {direct_count:,}")

    log(f"    Missing both fields: {missing_count:,}")

    log(f"    IP field coverage: {fmt(coverage_pct)}%")

    log(f"    Invalid distinct values: {invalid_values:,}")

    log(f"    Unique blocked IPs observed: {count:,}")

    # Individual IP addresses are never exported.

    unique_ips.clear()

    return {
        "unique_blocked_ips": count,
        "blocking_alerts": total_alerts,
        "embedded_count": embedded_count,
        "direct_count": direct_count,
        "missing_count": missing_count,
        "invalid_values": invalid_values,
        "coverage_pct": coverage_pct
    }


# ============================================================
# 7. UNIQUE SOURCE IPS ACROSS ALL ALERTS
# ============================================================

def extract_unique_source_ips(client, start, end):

    index = alert_indices(start, end)

    query = date_filter(start, end)

    try:

        result = client.search(
            index,
            {
                "size": 0,
                "track_total_hits": False,
                "query": query,
                "aggs": {
                    "unique_source_ips": cardinality(
                        DIRECT_IP_FIELD
                    )
                }
            }
        )

        count = result["aggregations"][
            "unique_source_ips"
        ]["value"]

        log(f"    Unique source IPs estimated: {count:,}")

        return {
            "count": count,
            "method": "Cardinality estimate"
        }

    except Exception:

        log(
            "    Cardinality failed. "
            "Using composite aggregation fallback."
        )

        # This fallback may take considerably longer.

        count = 0

        for value in client.composite_values(
            index,
            query,
            DIRECT_IP_FIELD,
            show_progress=False
        ):

            count += 1

            if count % 50000 == 0:

                log(
                    f"    Unique source values: {count:,}"
                )

        log(f"    Exact distinct source field values: {count:,}")

        return {
            "count": count,
            "method": "Exact distinct indexed field values"
        }


# ============================================================
# 8. MONITORING FILTER
# ============================================================

def monitoring_filter(start, end):

    return and_filter(
        date_filter(start, end),
        {
            "terms": {
                "status": list(ELIGIBLE_STATUSES)
            }
        },
        {
            "bool": {
                "must_not": [
                    {
                        "term": {
                            "id": "000"
                        }
                    }
                ]
            }
        }
    )


# ============================================================
# 9. EXACT UNIQUE AGENT COUNT
# ============================================================

def exact_unique_agents(client, start, end):

    query = monitoring_filter(start, end)

    count = 0

    for agent_id in client.composite_values(
        MONITOR_INDEX,
        query,
        "id",
        show_progress=False
    ):

        count += 1

    return count


# ============================================================
# 10. AGENT MONITORING AND PEAK ACTIVITY
# ============================================================

def extract_monitoring(client, start, end):

    query = monitoring_filter(start, end)

    # Split into seven-day chunks to limit aggregation size.

    cursor = start

    peak_active = -1
    peak_disconnected = -1

    peak_active_time = None
    peak_disconnected_time = None

    total_buckets = 0

    while cursor < end:

        chunk_end = min(
            cursor + timedelta(days=7),
            end
        )

        result = client.search(
            MONITOR_INDEX,
            {
                "size": 0,
                "track_total_hits": False,
                "query": monitoring_filter(
                    cursor,
                    chunk_end
                ),
                "aggs": {
                    "activity": {
                        "date_histogram": {
                            "field": "timestamp",
                            "fixed_interval": MONITOR_INTERVAL,
                            "min_doc_count": 1
                        },
                        "aggs": {
                            "active": {
                                "filter": {
                                    "term": {
                                        "status": "active"
                                    }
                                },
                                "aggs": {
                                    "agents": cardinality("id")
                                }
                            },
                            "disconnected": {
                                "filter": {
                                    "term": {
                                        "status": "disconnected"
                                    }
                                },
                                "aggs": {
                                    "agents": cardinality("id")
                                }
                            }
                        }
                    }
                }
            }
        )

        buckets = result["aggregations"][
            "activity"
        ]["buckets"]

        total_buckets += len(buckets)

        for bucket in buckets:

            active = bucket["active"]["agents"]["value"]

            disconnected = bucket[
                "disconnected"
            ]["agents"]["value"]

            timestamp = bucket["key_as_string"]

            if active > peak_active:

                peak_active = active
                peak_active_time = timestamp

            if disconnected > peak_disconnected:

                peak_disconnected = disconnected
                peak_disconnected_time = timestamp

        cursor = chunk_end

    if not total_buckets:

        raise RuntimeError(
            "No eligible monitoring records found."
        )

    total_agents = exact_unique_agents(
        client,
        start,
        end
    )

    log(f"    Unique monitored agents: {total_agents:,}")

    log(f"    Peak active agents: {peak_active:,}")

    log(f"    Peak disconnected agents: {peak_disconnected:,}")

    return {
        "total_agents": total_agents,
        "peak_active": peak_active,
        "peak_active_time": peak_active_time,
        "peak_disconnected": peak_disconnected,
        "peak_disconnected_time": peak_disconnected_time,
        "interval": MONITOR_INTERVAL,
        "snapshot_buckets": total_buckets
    }


# ============================================================
# 11. MONTHLY AGENT HISTORY
# ============================================================

def extract_monthly_history(
    client,
    year,
    selected_month,
    report_end,
    warnings
):

    rows = []

    for month in range(1, selected_month + 1):

        name = calendar.month_name[month]

        log(f"\n    Collecting {name} {year}...")

        start = month_start(year, month)

        end = min(
            next_month(year, month),
            report_end
        )

        try:

            data = extract_monitoring(
                client,
                start,
                end
            )

            rows.append({
                "month": name,
                **data
            })

        except Exception as exc:

            warning = (
                f"Monthly monitoring unavailable "
                f"for {name}: {exc}"
            )

            warnings.append(warning)

            log(f"    WARNING: {warning}")

            rows.append({
                "month": name,
                "total_agents": None,
                "peak_active": None,
                "peak_active_time": None,
                "peak_disconnected": None,
                "peak_disconnected_time": None,
                "interval": MONITOR_INTERVAL
            })

    return rows


# ============================================================
# 12. FIND HISTORICAL 15-MINUTE SNAPSHOT
# ============================================================

def find_snapshot_window(client, start, end):

    # For an incomplete current month, exclude the
    # ongoing 15-minute bucket.

    completed_end = floor_15_minutes(end)

    search_start = max(
        start,
        completed_end - timedelta(hours=24)
    )

    if completed_end <= search_start:

        raise RuntimeError(
            "No completed monitoring interval available."
        )

    result = client.search(
        MONITOR_INDEX,
        {
            "size": 0,
            "track_total_hits": False,
            "query": date_filter(
                search_start,
                completed_end
            ),
            "aggs": {
                "snapshots": {
                    "date_histogram": {
                        "field": "timestamp",
                        "fixed_interval": "15m",
                        "min_doc_count": 1
                    }
                }
            }
        }
    )

    buckets = result["aggregations"][
        "snapshots"
    ]["buckets"]

    if not buckets:

        raise RuntimeError(
            "No monitoring snapshots in final 24 hours."
        )

    latest = buckets[-1]

    snapshot_start = parse_date(
        latest["key_as_string"]
    )

    snapshot_end = snapshot_start + timedelta(minutes=15)

    previous_counts = [
        bucket["doc_count"]
        for bucket in buckets[-5:-1]
    ]

    reference_count = (
        statistics.median(previous_counts)
        if previous_counts
        else None
    )

    completeness = (
        latest["doc_count"] / reference_count * 100
        if reference_count
        else None
    )

    log(f"    Snapshot start: {iso(snapshot_start)}")

    log(f"    Snapshot end:   {iso(snapshot_end)}")

    log(f"    Snapshot documents: {latest['doc_count']:,}")

    return {
        "start": snapshot_start,
        "end": snapshot_end,
        "document_count": latest["doc_count"],
        "reference_count": reference_count,
        "completeness_pct": completeness
    }


# ============================================================
# 13. EXACT HISTORICAL AGENT SNAPSHOT
# ============================================================

def extract_historical_snapshot(client, start, end):

    window = find_snapshot_window(
        client,
        start,
        end
    )

    # Retrieve all statuses first.
    # Select the latest record per ID.
    # Apply eligibility only after deduplication.

    query = and_filter(
        date_filter(
            window["start"],
            window["end"]
        ),
        {
            "bool": {
                "must_not": [
                    {
                        "term": {
                            "id": "000"
                        }
                    }
                ]
            }
        }
    )

    agents = {}

    after = None
    duplicates = 0
    raw_documents = 0

    while True:

        composite = {
            "size": COMPOSITE_SIZE,
            "sources": [
                {
                    "agent_id": {
                        "terms": {
                            "field": "id"
                        }
                    }
                }
            ]
        }

        if after:
            composite["after"] = after

        result = client.search(
            MONITOR_INDEX,
            {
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
                                    "sort": [
                                        {
                                            "timestamp": {
                                                "order": "desc"
                                            }
                                        }
                                    ],
                                    "_source": [
                                        "id",
                                        "status",
                                        "group",
                                        "lastKeepAlive",
                                        "disconnection_time",
                                        "timestamp"
                                    ]
                                }
                            }
                        }
                    }
                }
            }
        )

        raw_documents = exact_hits(result)

        aggregation = result["aggregations"]["agents"]

        buckets = aggregation.get("buckets", [])

        if not buckets:
            break

        for bucket in buckets:

            agent_id = str(
                bucket["key"]["agent_id"]
            )

            records = bucket["latest_record"][
                "hits"
            ]["hits"]

            if not records:
                continue

            duplicates += max(
                0,
                bucket["doc_count"] - 1
            )

            agents[agent_id] = records[0]["_source"]

        log(
            f"    Historical agents retrieved: "
            f"{len(agents):,}"
        )

        new_after = aggregation.get("after_key")

        if not new_after:
            break

        if new_after == after:

            raise RuntimeError(
                "Historical pagination did not advance."
            )

        after = new_after

    eligible = [
        agent
        for agent in agents.values()
        if agent.get("status") in ELIGIBLE_STATUSES
    ]

    if not eligible:

        raise RuntimeError(
            "Historical snapshot contains no eligible agents."
        )

    active = sum(
        agent.get("status") == "active"
        for agent in eligible
    )

    disconnected = sum(
        agent.get("status") == "disconnected"
        for agent in eligible
    )

    latest_record_time = max(
        (
            parse_date(agent.get("timestamp"))
            for agent in eligible
            if parse_date(agent.get("timestamp")) is not None
        ),
        default=window["start"]
    )

    log(f"    Raw documents: {raw_documents:,}")

    log(f"    Duplicate documents: {duplicates:,}")

    log(f"    Eligible unique agents: {len(eligible):,}")

    log(f"    Active agents: {active:,}")

    log(f"    Disconnected agents: {disconnected:,}")

    return {
        "timestamp": iso(latest_record_time),
        "window_start": iso(window["start"]),
        "window_end": iso(window["end"]),
        "agents": eligible,
        "total": len(eligible),
        "active": active,
        "disconnected": disconnected,
        "raw_documents": raw_documents,
        "duplicates": duplicates,
        "excluded_statuses": len(agents) - len(eligible),
        "completeness_pct": window["completeness_pct"]
    }


# ============================================================
# 14. REGIONAL COVERAGE
# ============================================================

def extract_regions(snapshot):

    counts = {
        "Region A": 0,
        "Region B": 0,
        "Region C": 0,
        "Others": 0
    }

    ambiguous = 0

    observed_groups = Counter()

    for agent in snapshot["agents"]:

        groups = normalize_groups(
            agent.get("group")
        )

        observed_groups.update(groups)

        matches = [
            region
            for region, allowed in REGION_GROUPS.items()
            if groups.intersection(allowed)
        ]

        if len(matches) == 1:

            counts[matches[0]] += 1

        else:

            counts["Others"] += 1

            if len(matches) > 1:
                ambiguous += 1

    total = sum(counts.values())

    if total != snapshot["total"]:

        raise RuntimeError(
            "Regional totals do not reconcile."
        )

    log(f"    Region A: {counts['Region A']:,}")

    log(f"    Region B: {counts['Region B']:,}")

    log(f"    Region C: {counts['Region C']:,}")

    log(f"    Others: {counts['Others']:,}")

    log(f"    Overall total: {total:,}")

    log(f"    Ambiguous memberships: {ambiguous:,}")

    return {
        **counts,
        "total": total,
        "ambiguous": ambiguous,
        "observed_groups": dict(observed_groups)
    }


# ============================================================
# 15. HISTORICAL DISCONNECTION ANALYSIS
# ============================================================

def extract_disconnection(snapshot):

    reference = parse_date(
        snapshot["timestamp"]
    )

    if reference is None:

        raise RuntimeError(
            "Invalid historical snapshot timestamp."
        )

    total = snapshot["total"]

    disconnected = 0

    over_30 = 0
    over_60 = 0

    unknown = 0

    for agent in snapshot["agents"]:

        if agent.get("status") != "disconnected":
            continue

        disconnected += 1

        last_seen = parse_date(
            agent.get("lastKeepAlive")
        )

        if last_seen is None or last_seen > reference:

            unknown += 1
            continue

        age = reference - last_seen

        if age > timedelta(days=30):
            over_30 += 1

        if age > timedelta(days=60):
            over_60 += 1

    pct_30 = (
        over_30 / total * 100
        if total
        else None
    )

    pct_60 = (
        over_60 / total * 100
        if total
        else None
    )

    log(f"    Historical population: {total:,}")

    log(f"    Disconnected agents: {disconnected:,}")

    log(f"    Disconnected over 30 days: {over_30:,}")

    log(f"    Disconnected over 60 days: {over_60:,}")

    log(f"    Unknown last keep-alive: {unknown:,}")

    return {
        "snapshot": snapshot["timestamp"],
        "total": total,
        "disconnected": disconnected,
        "over_30": over_30,
        "over_60": over_60,
        "remaining_30": total - over_30,
        "remaining_60": total - over_60,
        "percentage_30": pct_30,
        "percentage_60": pct_60,
        "unknown": unknown
    }


# ============================================================
# 16. CURRENT MANAGER AGENTS FOR CIS
# ============================================================

def extract_current_agents(client):

    agents = {}

    for agent in client.manager_pages(
        "agents",
        {
            "select": "id,status"
        }
    ):

        agent_id = str(
            agent.get("id", "")
        )

        if not agent_id or agent_id == "000":
            continue

        if agent.get("status") not in ELIGIBLE_STATUSES:
            continue

        agents[agent_id] = agent

    log(
        f"    Current eligible Manager agents: "
        f"{len(agents):,}"
    )

    return list(agents.values())


# ============================================================
# 17. CIS COMPLIANCE
# ============================================================

def extract_cis(client, agents, workers):

    workers = max(
        1,
        min(workers, 8)
    )

    passed = []
    failed = []
    scores = []

    assessed_agents = 0
    no_assessment = 0
    failed_requests = 0

    snapshot_start = iso(
        datetime.now(UTC)
    )

    def worker(agent):

        agent_id = str(agent["id"])

        try:

            policies = list(
                client.manager_pages(
                    f"sca/{agent_id}"
                )
            )

            valid = []

            for policy in policies:

                identifier = (
                    str(policy.get("name", ""))
                    + " "
                    + str(policy.get("policy_id", ""))
                ).lower()

                if "cis" not in identifier:
                    continue

                passed_value = numeric(
                    policy.get("pass")
                )

                failed_value = numeric(
                    policy.get("fail")
                )

                score = numeric(
                    policy.get("score")
                )

                if None in (
                    passed_value,
                    failed_value,
                    score
                ):
                    continue

                if not 0 <= score <= 100:
                    continue

                if passed_value < 0 or failed_value < 0:
                    continue

                valid.append((
                    passed_value,
                    failed_value,
                    score
                ))

            return "ok", valid

        except Exception:

            return "failed", []

    with ThreadPoolExecutor(
        max_workers=workers
    ) as pool:

        for number, result in enumerate(
            pool.map(worker, agents),
            start=1
        ):

            status, policies = result

            if status == "failed":

                failed_requests += 1

            elif not policies:

                no_assessment += 1

            else:

                assessed_agents += 1

                for passed_value, failed_value, score in policies:

                    passed.append(passed_value)

                    failed.append(failed_value)

                    scores.append(score)

            if number % 100 == 0 or number == len(agents):

                log(
                    f"    CIS progress: "
                    f"{number:,}/{len(agents):,}"
                )

    snapshot_end = iso(
        datetime.now(UTC)
    )

    data = {
        "snapshot_start": snapshot_start,
        "snapshot_end": snapshot_end,
        "eligible_agents": len(agents),
        "assessed_agents": assessed_agents,
        "no_assessment": no_assessment,
        "failed_requests": failed_requests,
        "assessment_count": len(scores),

        "average_passed":
            round(statistics.mean(passed), 1)
            if passed else None,

        "average_failed":
            round(statistics.mean(failed), 1)
            if failed else None,

        "average_score":
            round(statistics.mean(scores), 3)
            if scores else None,

        "coverage":
            assessed_agents / len(agents) * 100
            if agents else None
    }

    log(
        f"    Average CIS passed: "
        f"{fmt(data['average_passed'])}"
    )

    log(
        f"    Average CIS failed: "
        f"{fmt(data['average_failed'])}"
    )

    log(
        f"    Average CIS score: "
        f"{fmt(data['average_score'])}"
    )

    log(
        f"    CIS failed requests: "
        f"{failed_requests:,}"
    )

    return data


# ============================================================
# 18. SAFE EXTRACTION
# ============================================================

def safe_extract(label, function, default, warnings):

    try:

        return function()

    except Exception as exc:

        message = f"{label}: {exc}"

        warnings.append(message)

        log(f"    WARNING: {message}")

        return default


# ============================================================
# 19. REPORT KPI STRUCTURE
# ============================================================

def build_kpis(data):

    alerts = data.get("alerts") or {}

    ips = data.get("ips") or {}

    source = data.get("source_ips") or {}

    monitoring = data.get("monitoring") or {}

    snapshot = data.get("snapshot") or {}

    regions = data.get("regions") or {}

    disc = data.get("disconnection") or {}

    cis = data.get("cis") or {}

    return [
        (
            "Security Events",
            "Total security events",
            alerts.get("security_events")
        ),
        (
            "Security Events",
            "Total response actions",
            alerts.get("response_actions")
        ),
        (
            "Security Events",
            "Unique blocked IPs observed",
            ips.get("unique_blocked_ips")
        ),
        (
            "Security Events",
            "Unique source IPs detected",
            source.get("count")
        ),
        (
            "Agent Monitoring",
            "Total monitored agents - final seven days",
            monitoring.get("total_agents")
        ),
        (
            "Agent Monitoring",
            "Peak active agents",
            monitoring.get("peak_active")
        ),
        (
            "Agent Monitoring",
            "Peak active timestamp UTC",
            monitoring.get("peak_active_time")
        ),
        (
            "Agent Monitoring",
            "Peak disconnected agents",
            monitoring.get("peak_disconnected")
        ),
        (
            "Agent Monitoring",
            "Peak disconnected timestamp UTC",
            monitoring.get("peak_disconnected_time")
        ),
        (
            "Month-End Snapshot",
            "Total eligible agents",
            snapshot.get("total")
        ),
        (
            "Month-End Snapshot",
            "Active agents",
            snapshot.get("active")
        ),
        (
            "Month-End Snapshot",
            "Disconnected agents",
            snapshot.get("disconnected")
        ),
        (
            "Disconnection Analysis",
            "Disconnected over 30 days",
            disc.get("over_30")
        ),
        (
            "Disconnection Analysis",
            "Remaining agents after 30-day exclusion",
            disc.get("remaining_30")
        ),
        (
            "Disconnection Analysis",
            "Disconnected over 30 days (%)",
            disc.get("percentage_30")
        ),
        (
            "Disconnection Analysis",
            "Disconnected over 60 days",
            disc.get("over_60")
        ),
        (
            "Disconnection Analysis",
            "Remaining agents after 60-day exclusion",
            disc.get("remaining_60")
        ),
        (
            "Disconnection Analysis",
            "Disconnected over 60 days (%)",
            disc.get("percentage_60")
        ),
        (
            "Active Response",
            "Firewall-drop",
            alerts.get("firewall_drop")
        ),
        (
            "Active Response",
            "Host-deny",
            alerts.get("host_deny")
        ),
        (
            "Active Response",
            "Netsh add",
            alerts.get("netsh")
        ),
        (
            "Active Response",
            "Other actions",
            alerts.get("other_actions")
        ),
        (
            "Regional Coverage",
            "Region A agents",
            regions.get("Region A")
        ),
        (
            "Regional Coverage",
            "Region B agents",
            regions.get("Region B")
        ),
        (
            "Regional Coverage",
            "Region C agents",
            regions.get("Region C")
        ),
        (
            "Regional Coverage",
            "Other agents",
            regions.get("Others")
        ),
        (
            "Regional Coverage",
            "Regional overall total",
            regions.get("total")
        ),
        (
            "CIS Compliance - Current Snapshot",
            "Average CIS passed checks",
            cis.get("average_passed")
        ),
        (
            "CIS Compliance - Current Snapshot",
            "Average CIS failed checks",
            cis.get("average_failed")
        ),
        (
            "CIS Compliance - Current Snapshot",
            "Average CIS compliance score (%)",
            cis.get("average_score")
        )
    ]


# ============================================================
# 20. EXCEL FORMATTING
# ============================================================

def add_sheet(workbook, name, headers, rows):

    sheet = workbook.create_sheet(name)

    sheet.append(headers)

    for row in rows:

        sheet.append([
            "N/A" if value is None else value
            for value in row
        ])

    for cell in sheet[1]:

        cell.fill = PatternFill(
            "solid",
            fgColor="17365D"
        )

        cell.font = Font(
            bold=True,
            color="FFFFFF"
        )

        cell.alignment = Alignment(
            vertical="center",
            wrap_text=True
        )

    sheet.row_dimensions[1].height = 30

    for row in sheet.iter_rows(min_row=2):

        for cell in row:

            if cell.row % 2 == 0:

                cell.fill = PatternFill(
                    "solid",
                    fgColor="EDF3F8"
                )

            if isinstance(cell.value, int):

                cell.number_format = "#,##0"

            elif isinstance(cell.value, float):

                cell.number_format = "#,##0.000"

            cell.alignment = Alignment(
                vertical="center",
                wrap_text=True
            )

    for column in sheet.columns:

        letter = get_column_letter(
            column[0].column
        )

        width = max(
            len(str(cell.value or ""))
            for cell in column
        )

        sheet.column_dimensions[letter].width = min(
            max(width + 4, 16),
            90
        )

    sheet.freeze_panes = "A2"

    sheet.auto_filter.ref = sheet.dimensions

    return sheet


# ============================================================
# 21. EXCEL EXPORT
# ============================================================

def export_excel(
    path,
    data,
    kpis,
    client,
    warnings
):

    workbook = Workbook()

    workbook.remove(workbook.active)

    add_sheet(
        workbook,
        "Report_KPIs",
        ["Section", "KPI", "Value"],
        kpis
    )

    history = data.get("history") or []

    add_sheet(
        workbook,
        "Monthly_Agent_Count",
        [
            "Month",
            "Unique monitored agents"
        ],
        [
            [
                row["month"],
                row.get("total_agents")
            ]
            for row in history
        ]
    )

    add_sheet(
        workbook,
        "Monthly_Agent_Activity",
        [
            "Month",
            "Peak active",
            "Active peak UTC",
            "Peak disconnected",
            "Disconnected peak UTC",
            "Monitoring interval"
        ],
        [
            [
                row["month"],
                row.get("peak_active"),
                row.get("peak_active_time"),
                row.get("peak_disconnected"),
                row.get("peak_disconnected_time"),
                row.get("interval")
            ]
            for row in history
        ]
    )

    sections = [
        (
            "Month-End Snapshot",
            "Month_End_Snapshot"
        ),
        (
            "Active Response",
            "Active_Response"
        ),
        (
            "Regional Coverage",
            "Regional_Coverage"
        ),
        (
            "Disconnection Analysis",
            "Disconnection_Analysis"
        ),
        (
            "CIS Compliance - Current Snapshot",
            "CIS_Compliance"
        )
    ]

    for section, name in sections:

        rows = [
            [metric, value]
            for category, metric, value in kpis
            if category == section
        ]

        if section == "Active Response":

            rows.append([
                "Total response actions",
                (data.get("alerts") or {}).get(
                    "response_actions"
                )
            ])

        add_sheet(
            workbook,
            name,
            ["Metric", "Value"],
            rows
        )

    snapshot = data.get("snapshot") or {}

    cis = data.get("cis") or {}

    regions = data.get("regions") or {}

    disc = data.get("disconnection") or {}

    source = data.get("source_ips") or {}

    status_rows = [
        ["Reporting period", data["period"]],
        ["Reporting start UTC", data["start"]],
        ["Reporting end UTC", data["end"]],
        ["Monitoring start UTC", data["monitoring_start"]],
        ["Partial reporting month", str(data["partial_month"])],
        ["Monitoring interval", MONITOR_INTERVAL],

        [
            "Historical snapshot start UTC",
            snapshot.get("window_start")
        ],
        [
            "Historical snapshot end UTC",
            snapshot.get("window_end")
        ],
        [
            "Historical snapshot timestamp UTC",
            snapshot.get("timestamp")
        ],
        [
            "Historical raw documents",
            snapshot.get("raw_documents")
        ],
        [
            "Historical duplicate documents",
            snapshot.get("duplicates")
        ],
        [
            "Excluded agent statuses",
            snapshot.get("excluded_statuses")
        ],
        [
            "Snapshot relative completeness (%)",
            snapshot.get("completeness_pct")
        ],
        [
            "Ambiguous regional memberships",
            regions.get("ambiguous")
        ],
        [
            "Unknown last keep-alive",
            disc.get("unknown")
        ],
        [
            "Source IP counting method",
            source.get("method")
        ],
        [
            "Blocked IP methodology",
            "Composite aggregation; embedded IP with direct fallback"
        ],
        [
            "CIS extraction start UTC",
            cis.get("snapshot_start")
        ],
        [
            "CIS extraction end UTC",
            cis.get("snapshot_end")
        ],
        [
            "CIS eligible agents",
            cis.get("eligible_agents")
        ],
        [
            "CIS assessed agents",
            cis.get("assessed_agents")
        ],
        [
            "CIS agents without assessment",
            cis.get("no_assessment")
        ],
        [
            "CIS failed requests",
            cis.get("failed_requests")
        ],
        [
            "CIS assessments included",
            cis.get("assessment_count")
        ],
        [
            "CIS coverage (%)",
            cis.get("coverage")
        ],
        [
            "Successful queries",
            client.successful_queries
        ],
        [
            "Failed queries",
            client.failed_queries
        ],
        [
            "Retry attempts",
            client.retry_attempts
        ],
        [
            "Regional policy",
            "Expanded geographical groups; ambiguous in Others"
        ],
        [
            "Archive/deleted-group policy",
            "Retained when active or disconnected"
        ],
        [
            "Monthly agent counts",
            "Exact distinct indexed agent IDs"
        ],
        [
            "Monitoring peak counts",
            "15-minute cardinality estimates"
        ],
        [
            "CIS methodology",
            "Current Manager assessments; per-policy averages"
        ],
        [
            "Extraction scope",
            "Security events, monitoring, regions and CIS only"
        ],
        [
            "Excluded data",
            "Vulnerability, software, browser, EOL and storage"
        ]
    ]

    for warning in warnings:

        status_rows.append([
            "Warning",
            warning
        ])

    add_sheet(
        workbook,
        "Extraction_Status",
        ["Parameter", "Value"],
        status_rows
    )

    workbook.save(path)


# ============================================================
# 22. KPI-ONLY TXT EXPORT
# ============================================================

def export_text(path, data, kpis):

    lines = [
        "=" * 72,
        "REGIONAL KPI NUMBERS",
        f"Reporting period: {data['period']}",
        "=" * 72
    ]

    if data["partial_month"]:

        lines.append(
            "Reporting status: PARTIAL MONTH"
        )

    current_section = None

    for section, metric, value in kpis:

        if section != current_section:

            lines.extend([
                "",
                section.upper(),
                "-" * 72
            ])

            current_section = section

        lines.append(
            f"{metric:<52}: {fmt(value)}"
        )

    lines.extend([
        "",
        "MONTHLY AGENT COUNT AND ACTIVITY",
        "-" * 72,
        f"{'Month':<15}"
        f"{'Total':>12}"
        f"{'Active peak':>15}"
        f"{'Disc. peak':>15}"
    ])

    for row in data.get("history") or []:

        lines.append(
            f"{row['month']:<15}"
            f"{fmt(row.get('total_agents')):>12}"
            f"{fmt(row.get('peak_active')):>15}"
            f"{fmt(row.get('peak_disconnected')):>15}"
        )

    snapshot = data.get("snapshot") or {}

    cis = data.get("cis") or {}

    source = data.get("source_ips") or {}

    lines.extend([
        "",
        "KPI REFERENCE",
        "-" * 72,
        f"Historical snapshot UTC: "
        f"{fmt(snapshot.get('timestamp'))}",

        f"Monitoring interval: {MONITOR_INTERVAL}",

        f"Source IP count method: "
        f"{fmt(source.get('method'))}",

        f"CIS extraction UTC: "
        f"{fmt(cis.get('snapshot_start'))}"
    ])

    path.write_text(
        "\n".join(lines) + "\n",
        encoding="utf-8"
    )


# ============================================================
# 23. MAIN EXECUTION
# ============================================================

def main():

    parser = argparse.ArgumentParser(
        description=(
            "Regional KPI Extractor"
        )
    )

    parser.add_argument(
        "--year",
        type=int
    )

    parser.add_argument(
        "--month",
        type=int,
        choices=range(1, 13)
    )

    parser.add_argument(
        "--cis-workers",
        type=int,
        default=CIS_WORKERS
    )

    parser.add_argument(
        "--output",
        default="."
    )

    parser.add_argument(
        "--skip-cis",
        action="store_true",
        help="Skip current CIS assessment extraction."
    )

    args = parser.parse_args()

    started = time.monotonic()

    log("=" * 72)
    log("REGIONAL KPI EXTRACTOR")
    log("FINAL CONSOLIDATED VERSION")
    log("=" * 72)

    period = select_period(args)

    year = period["year"]

    month = period["month"]

    start = period["start"]

    end = period["end"]

    monitoring_start = period["monitoring_start"]

    report_name = (
        f"{calendar.month_name[month]} {year}"
    )

    warnings = []

    log(f"\nReporting period: {report_name}")

    log(f"Reporting start UTC: {iso(start)}")

    log(f"Reporting end UTC:   {iso(end)}")

    log(f"Monitoring start:    {iso(monitoring_start)}")

    log(f"Monitoring interval: {MONITOR_INTERVAL}")

    if period["partial_month"]:

        warnings.append(
            "Selected reporting month is incomplete."
        )

        log("WARNING: Selected month is incomplete.")

    if VERIFY_SSL is False:

        warnings.append(
            "TLS certificate verification was disabled."
        )

        log("WARNING: TLS verification disabled.")

    client = WazuhClient()

    data = {
        "period": report_name,
        "start": iso(start),
        "end": iso(end),
        "monitoring_start": iso(monitoring_start),
        "partial_month": period["partial_month"]
    }

    # --------------------------------------------------------
    # STEP 1 - CONNECTION
    # --------------------------------------------------------

    log("\n[1/10] Testing Wazuh connections...")

    client.test_indexer(
        alert_indices(start, end)
    )

    manager_available = False

    if not args.skip_cis:

        try:

            client.test_manager()

            manager_available = True

        except Exception as exc:

            warnings.append(
                f"Manager authentication failed: {exc}"
            )

            log(
                "    WARNING: Manager unavailable. "
                "Indexer extraction will continue."
            )

    # --------------------------------------------------------
    # STEP 2 - SECURITY EVENTS
    # --------------------------------------------------------

    log("\n[2/10] Extracting security events and responses...")

    data["alerts"] = safe_extract(
        "Security events",
        lambda: extract_alert_statistics(
            client,
            start,
            end
        ),
        {},
        warnings
    )

    # --------------------------------------------------------
    # STEP 3 - BLOCKED IPS
    # --------------------------------------------------------

    log("\n[3/10] Extracting exact unique blocked IPs...")

    data["ips"] = safe_extract(
        "Blocked IP extraction",
        lambda: extract_blocked_ips(
            client,
            start,
            end
        ),
        {},
        warnings
    )

    alerts = data["alerts"]

    ips = data["ips"]

    if alerts and ips:

        expected = (
            alerts["firewall_drop"]
            + alerts["host_deny"]
            + alerts["netsh"]
        )

        if ips["blocking_alerts"] != expected:

            warnings.append(
                "Blocking alert total does not reconcile "
                "with active response categories."
            )

        if ips["missing_count"]:

            warnings.append(
                "Some blocking alerts have neither IP field. "
                "Blocked IP KPI represents observed addresses."
            )

        if ips["invalid_values"]:

            warnings.append(
                "Invalid blocked IP field values were excluded."
            )

    # --------------------------------------------------------
    # STEP 4 - UNIQUE SOURCE IPS
    # --------------------------------------------------------

    log("\n[4/10] Extracting unique source IPs...")

    data["source_ips"] = safe_extract(
        "Unique source IP extraction",
        lambda: extract_unique_source_ips(
            client,
            start,
            end
        ),
        {},
        warnings
    )

    # --------------------------------------------------------
    # STEP 5 - FINAL SEVEN DAYS
    # --------------------------------------------------------

    log("\n[5/10] Extracting final seven-day monitoring...")

    data["monitoring"] = safe_extract(
        "Seven-day monitoring",
        lambda: extract_monitoring(
            client,
            monitoring_start,
            end
        ),
        {},
        warnings
    )

    # --------------------------------------------------------
    # STEP 6 - MONTHLY HISTORY
    # --------------------------------------------------------

    log("\n[6/10] Extracting monthly monitoring history...")

    data["history"] = extract_monthly_history(
        client,
        year,
        month,
        end,
        warnings
    )

    # --------------------------------------------------------
    # STEP 7 - HISTORICAL SNAPSHOT
    # --------------------------------------------------------

    log("\n[7/10] Extracting historical month-end snapshot...")

    data["snapshot"] = safe_extract(
        "Historical snapshot",
        lambda: extract_historical_snapshot(
            client,
            start,
            end
        ),
        {},
        warnings
    )

    snapshot = data["snapshot"]

    if snapshot:

        completeness = snapshot.get(
            "completeness_pct"
        )

        if completeness is None or not (
            98 <= completeness <= 102
        ):

            warnings.append(
                "Latest monitoring snapshot differs from "
                "recent snapshot sizes. Review completeness."
            )

        snapshot_end = parse_date(
            snapshot["window_end"]
        )

        if snapshot_end and (
            end - snapshot_end > timedelta(minutes=30)
        ):

            warnings.append(
                "Historical snapshot is older than expected."
            )

    # --------------------------------------------------------
    # STEP 8 - REGIONS AND DISCONNECTION
    # --------------------------------------------------------

    log("\n[8/10] Extracting regional and disconnection KPIs...")

    if snapshot:

        data["regions"] = safe_extract(
            "Regional coverage",
            lambda: extract_regions(snapshot),
            {},
            warnings
        )

        data["disconnection"] = safe_extract(
            "Disconnection analysis",
            lambda: extract_disconnection(snapshot),
            {},
            warnings
        )

        if data["regions"].get("ambiguous", 0):

            warnings.append(
                "Agents with multiple regional memberships "
                "were assigned to Others."
            )

        if data["disconnection"].get("unknown", 0):

            warnings.append(
                "Some disconnected agents have missing or "
                "invalid last keep-alive timestamps."
            )

    else:

        data["regions"] = {}

        data["disconnection"] = {}

        warnings.append(
            "Historical regional and disconnection "
            "figures are unavailable."
        )

    # --------------------------------------------------------
    # STEP 9 - CIS
    # --------------------------------------------------------

    log("\n[9/10] Extracting CIS compliance...")

    data["cis"] = {}

    if args.skip_cis:

        log("    CIS extraction skipped by request.")

        warnings.append(
            "CIS extraction was skipped."
        )

    elif manager_available:

        current_agents = safe_extract(
            "Current Manager agents",
            lambda: extract_current_agents(client),
            [],
            warnings
        )

        if current_agents:

            data["cis"] = safe_extract(
                "CIS compliance",
                lambda: extract_cis(
                    client,
                    current_agents,
                    args.cis_workers
                ),
                {},
                warnings
            )

        if data["cis"].get("failed_requests", 0):

            warnings.append(
                "Some CIS requests failed after retries. "
                "Averages exclude unavailable assessments."
            )

        warnings.append(
            "CIS figures represent current assessments, "
            "not reconstructed historical compliance."
        )

    else:

        warnings.append(
            "CIS unavailable because Manager connection failed."
        )

    # --------------------------------------------------------
    # STEP 10 - VALIDATION AND EXPORT
    # --------------------------------------------------------

    log("\n[10/10] Validating and generating report files...")

    regions = data.get("regions") or {}

    disc = data.get("disconnection") or {}

    if snapshot and regions:

        if regions["total"] != snapshot["total"]:

            warnings.append(
                "Regional and historical snapshot "
                "populations do not reconcile."
            )

    if snapshot and disc:

        if disc["total"] != snapshot["total"]:

            warnings.append(
                "Disconnection and snapshot populations "
                "do not reconcile."
            )

        if not (
            disc["over_60"]
            <= disc["over_30"]
            <= disc["disconnected"]
            <= disc["total"]
        ):

            warnings.append(
                "Disconnection threshold validation failed."
            )

    warnings.append(
        "Monitoring peaks are cardinality estimates; "
        "original dashboard methodology is not fully reconciled."
    )

    warnings.append(
        "Regional classification uses the expanded geographical "
        "mapping, including eligible archive groups."
    )

    output = Path(
        args.output
    ).expanduser().resolve()

    output.mkdir(
        parents=True,
        exist_ok=True
    )

    filename = (
        f"regional_kpi_"
        f"{calendar.month_name[month]}_{year}"
    )

    excel_path = output / f"{filename}.xlsx"

    text_path = output / f"{filename}.txt"

    kpis = build_kpis(data)

    export_excel(
        excel_path,
        data,
        kpis,
        client,
        warnings
    )

    export_text(
        text_path,
        data,
        kpis
    )

    # --------------------------------------------------------
    # FINAL TERMINAL SUMMARY
    # --------------------------------------------------------

    log("\n" + "=" * 72)

    log("FINAL REPORT KPI NUMBERS")

    log("=" * 72)

    current_section = None

    for section, metric, value in kpis:

        if section != current_section:

            log(f"\n{section.upper()}")

            log("-" * 72)

            current_section = section

        log(
            f"{metric:<52}: {fmt(value)}"
        )

    log("\n" + "=" * 72)

    log("MONTHLY AGENT HISTORY")

    log("=" * 72)

    log(
        f"{'Month':<15}"
        f"{'Total':>12}"
        f"{'Active peak':>15}"
        f"{'Disc. peak':>15}"
    )

    for row in data.get("history") or []:

        log(
            f"{row['month']:<15}"
            f"{fmt(row.get('total_agents')):>12}"
            f"{fmt(row.get('peak_active')):>15}"
            f"{fmt(row.get('peak_disconnected')):>15}"
        )

    log("\n" + "=" * 72)

    log("EXTRACTION STATUS")

    log("=" * 72)

    log(
        f"Successful queries : "
        f"{client.successful_queries:,}"
    )

    log(
        f"Failed queries     : "
        f"{client.failed_queries:,}"
    )

    log(
        f"Retry attempts     : "
        f"{client.retry_attempts:,}"
    )

    log(
        f"Warnings           : "
        f"{len(warnings):,}"
    )

    for warning in warnings:

        log(f"WARNING: {warning}")

    elapsed = time.monotonic() - started

    log(
        f"\nExecution time: "
        f"{elapsed / 60:.2f} minutes"
    )

    log(f"\nExcel file: {excel_path}")

    log(f"TXT file:   {text_path}")

    log(
        "\nNo individual IP addresses or endpoint "
        "records were exported."
    )

    log(
        "No vulnerability, software, browser, EOL "
        "or storage data was extracted."
    )

    log("\nExtraction completed. Review warnings before reporting.")


# ============================================================
# 24. SCRIPT ENTRY POINT
# ============================================================

if __name__ == "__main__":

    try:

        main()

    except KeyboardInterrupt:

        log("\nExtraction cancelled by user.")

        raise SystemExit(130)

    except Exception as exc:

        log(f"\nFATAL ERROR: {exc}")

        raise SystemExit(1)
