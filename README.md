
# Firewall Log Parser

Parse Palo Alto or Cisco ASA logs, aggregate top talkers/ports, and output a Markdown summary.

## Quick Start
```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python -m firewall_log_parser --file sample_logs.txt --markdown report.md
```
