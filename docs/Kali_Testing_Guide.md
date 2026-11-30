# SentinelAI: Isolated Kali Lab Testing Guide

This guide covers controlled testing of systems you own inside a private virtual lab. It does not authorize scanning any campus, workplace, home, public, or third-party network.

## 1. Build an isolated lab

Create a host-only/internal virtual network containing:

- Kali Linux as the test source.
- A disposable target VM that exposes only the services needed for the exercise.
- The SentinelAI sensor/backend, either on the host or a separate VM connected to that same lab network.

Do not use bridged networking or a default route on the attack/test interface. If you need internet access to install software, disconnect it before testing. Snapshot the target, use dummy data and accounts, and write down the exact lab subnet, Kali IP, target IP, capture interface and test window. Never scan a subnet to discover targets as part of this procedure.

## 2. Start and verify SentinelAI

Start the database/backend/dashboard using the project's run instructions. Start the sensor on the interface connected to the lab network. Confirm the backend health endpoint and dashboard are reachable from the lab, and confirm the sensor is writing events.

Before sending traffic, configure Suricata's capture interface and `HOME_NET` to the exact lab interface/subnet. The checked-in configuration currently has hard-coded interface GUIDs and broad RFC1918 ranges. Do not assume those values match your VM setup. For routine tests, disable packet payload and printable-payload capture in `suricata_sentinel.yaml` so logs do not collect unrelated content.

Record the start time and confirm the only target is the disposable test VM.

## 3. Scenario A: limited port discovery

Expose a small set of known test services on the target, then from Kali run a low-rate TCP connect scan against that one IP:

```bash
nmap -sT -Pn -p 22,80,8000,5173 --max-rate 10 <LAB_TARGET_IP>
```

Remove ports from the list if they are not intentionally exposed. Do not add broad subnet ranges, `-A`, NSE exploit scripts, evasion flags, or high-rate options. This test checks whether the sensor observes a small, scoped service-discovery event.

## 4. Scenario B: controlled authentication failures

Only if the target is a disposable VM with SSH intentionally enabled, create a temporary test account with a dummy password. Make a few manual login attempts using an incorrect password, then stop. Confirm Wazuh or another endpoint logger is installed and configured before expecting an endpoint alert.

Do not use Hydra, password lists, or repeated automated login attempts. The current `/api/v1/sensors/wazuh` route accepts Wazuh-shaped JSON; it does not install Wazuh or independently observe endpoint logins.

## 5. Scenario C: local web telemetry

Use a deliberately vulnerable training application running on the disposable target, such as a local OWASP Juice Shop instance. Browse to that app and observe normal requests, or run a passive/baseline check configured only for that app. Do not fuzz or actively scan the SentinelAI dashboard, API, or any service outside the lab target.

## 6. Trace each test end to end

For each scenario, capture:

1. Scenario name, timestamp, source/target VM, lab IPs, and in-scope ports.
2. Sanitized test command and brief result.
3. Matching Suricata `eve.json` or verified endpoint event.
4. SentinelAI API response and persisted event, alert, and incident IDs.
5. Dashboard screenshot and time from test event to alert.
6. Expected result, actual result, false positive/negative, and any missing stage.

Check timestamps before deciding an event was missed; clocks on VMs should be synchronized. Stop the test and sensor when complete, export sanitized evidence, remove temporary accounts/data, and revert the target snapshot.

## 7. Synthetic ingestion is a separate test

`simulate_kali_attack.py` and `test_suricata_alert.py` submit fabricated JSON to localhost. They test API-to-database/detection plumbing; they do **not** generate network packets or prove live sensor capture. Keep synthetic event evidence labeled as synthetic.

The supported event-ingest route is `/api/v1/events/ingest`. Sensor-shaped routes are under `/api/v1/sensors/`. These endpoints currently lack production authentication and rate limiting, so keep them bound to and reachable only from the isolated development lab.

## 8. Stop conditions

Stop immediately if the target IP/interface is uncertain, traffic appears on a non-lab interface, a service becomes unstable, or any system outside the disposable target receives traffic. Disconnect the lab interface and restore the target snapshot before continuing.
