# Iran Market Source API Auditor

I built this to probe target sites and pages, check whether they expose APIs, discover candidate API endpoints and specs, and inspect their response formats and schemas.

## Caveat
External probing cannot guarantee full discovery of auth-gated, SPA-only, or hidden endpoints. Treat outputs as an audit snapshot, not a complete map.

## Run

```bash
pip install httpx
python src/source_api_auditor.py
