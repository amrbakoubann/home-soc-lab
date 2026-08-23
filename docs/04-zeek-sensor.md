# 04 — Network sensor: Zeek + JA4 + the TLS Forensics Engine (SENSOR01)

SENSOR01 is both the lab's **default gateway** (so it sees all WS01 traffic)
and the passive sensor.

## Two NICs
- `eth0` on **vmbr1** (lab): `10.10.10.40/24`.
- `eth1` on **vmbr0** (NAT/uplink): DHCP or a routable IP.

Enable routing + NAT so the lab reaches the internet through SENSOR01:
```bash
sudo sysctl -w net.ipv4.ip_forward=1
sudo iptables -t nat -A POSTROUTING -o eth1 -j MASQUERADE
sudo iptables -A FORWARD -i eth0 -o eth1 -j ACCEPT
sudo iptables -A FORWARD -i eth1 -o eth0 -m state --state RELATED,ESTABLISHED -j ACCEPT
```
Every other lab host uses `10.10.10.40` as its gateway (set in docs/02/03).

## Zeek + JA4
Reuse the TLS Forensics Engine's `Dockerfile.zeek` (Zeek + FoxIO JA4 plugin).
Run it capturing on `eth0`:
```bash
docker run -d --name zeek --net=host -v $PWD/zeek_logs:/logs \
  <your-zeek-ja4-image> -i eth0
```
Confirm `zeek_logs/ssl.log` gets a `ja4` column on new TLS flows.

## The engine
Clone the TLS Forensics Engine on SENSOR01, point its live pipeline at the
sensor's `ssl.log`/`conn.log`, and let it score. Verdicts land in
`forensics.db`. (This repo does **not** vendor the engine — keep it its own
project; the bridge reads the DB by path.)

## Ship it two ways
- **Zeek → SIEM:** add the Elastic Agent's *Zeek* integration (or Filebeat
  with the Zeek module) so raw `ssl.log` reaches Elastic for hunting.
- **Verdicts → SIEM:** run the bridge (see repo README / `bridge/`).
