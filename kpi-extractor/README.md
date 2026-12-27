# KPI extractor

Python scripts that collect the numbers for a monthly security report from Wazuh. [Read the case study](https://krishpatel-soc.vercel.app/work/kpi-extractor).

| File | What it does |
| --- | --- |
| `wazuh_multi_client_kpi_extractor.py` | The main script. One client group, one month, all KPIs: agents, software, vulnerabilities, security events, blocked IPs, monitoring history and CIS results. |
| `wazuh_regional_kpi_extractor.py` | A smaller version for one client with several regions. It leaves out software and vulnerability data. |
| `queries/software-versions.txt` | Two Wazuh Indexer queries that list software versions, used to find end-of-life software. |

## Set up

```bash
pip install -r requirements.txt
export WAZUH_INDEXER_URL="https://wazuh-indexer.example.invalid:9200"
export WAZUH_API_URL="https://wazuh-manager.example.invalid:55000"
export WAZUH_INDEXER_USER="..."
export WAZUH_API_USER="..."
```

Use accounts that can only read. The scripts ask for both passwords. You can also set `WAZUH_INDEXER_PASS` and `WAZUH_API_PASS`.

TLS certificates are checked. If your server uses a private certificate authority, set `WAZUH_CA_BUNDLE` to its file. `WAZUH_VERIFY_SSL=false` turns the check off; use it only on a test server.

## Run

```bash
python wazuh_multi_client_kpi_extractor.py                          # asks for the client and the month
python wazuh_multi_client_kpi_extractor.py -g client-a -m October -y 2026
python wazuh_regional_kpi_extractor.py --year 2026 --month 10
```

For the regional script, first put your own agent groups in `REGION_GROUPS`.

Each run writes an Excel workbook and a text file. The main script stops without a report if its check finds another client's data. The files hold client data, so keep them out of Git.

## Limits

- The scripts only read from Wazuh. They were written for the `wazuh-alerts-4.x` indices.
- Software, vulnerability and CIS numbers show the day of the run, not the end of the month.
- An analyst should still check the numbers before they go into a report.
