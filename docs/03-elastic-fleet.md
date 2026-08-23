# 03 — SIEM: Elastic + Fleet (SIEM01) and agents (WS01)

## SIEM01 — Elastic Stack via Docker (Basic licence, free)
1. Ubuntu 22.04, static IP `10.10.10.30/24`, gateway `10.10.10.40`.
2. Install Docker + compose plugin.
3. **16 GB trim** — cap the JVM heap so Elasticsearch fits in 4 GB RAM. In
   your compose `.env`:
   ```
   ES_JAVA_OPTS=-Xms2g -Xmx2g
   KIBANA_MEM=1g
   ```
   `vm.max_map_count`: `sudo sysctl -w vm.max_map_count=262144` (persist in
   `/etc/sysctl.conf`).
4. Bring up Elasticsearch + Kibana + Fleet Server (use Elastic's official
   docker-compose for the stack version you pick; enable security).
5. Kibana at `https://10.10.10.30:5601`. In **Fleet**, copy the enrollment
   token and the Fleet Server URL.

## WS01 — Sysmon + Elastic Agent
1. **Sysmon** with a curated config:
   ```powershell
   iwr https://github.com/SwiftOnSecurity/sysmon-config/raw/master/sysmonconfig-export.xml -OutFile sysmon.xml
   .\Sysmon64.exe -accepteula -i sysmon.xml
   ```
2. **Elastic Agent** — install and enroll against Fleet:
   ```powershell
   .\elastic-agent.exe install --url=https://10.10.10.30:8220 `
     --enrollment-token=<TOKEN> --insecure
   ```
   (`--insecure` is for the lab self-signed CA only.)
3. Add the **Windows** and **Sysmon** integrations to the agent policy in
   Fleet so Security/Sysmon events map to ECS automatically.

## Milestone
In Kibana *Discover*, filter `host.name: "WS01"` and confirm a login or
process-creation event appears. That event flowing end-to-end — not the
install — is the week-1/2 milestone.

## Load the detections
Import the converted rules from `detections/elastic/` as Elastic Security
detection rules (EQL rule type), or paste the Lucene into custom queries.
Regenerate them any time with `make convert`.
