#!/usr/bin/env python3
"""Wazuh Manager custom integration: forward one native JSON alert to SentinelAI.

Install this script on the Wazuh manager under /var/ossec/integrations/ and
configure the matching custom integration in the manager's ossec.conf.
"""

import json
import sys
import time
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


MAX_ALERT_BYTES = 1_000_000


def main() -> int:
    if len(sys.argv) < 4:
        print("usage: wazuh_integration.py ALERT_JSON_FILE API_TOKEN WEBHOOK_URL", file=sys.stderr)
        return 2

    alert_path, api_token, webhook_url = sys.argv[1:4]
    if not api_token or not webhook_url.startswith(("https://", "http://127.0.0.1", "http://localhost")):
        print("missing API token or webhook URL must use HTTPS (HTTP allowed only for localhost lab)", file=sys.stderr)
        return 2

    try:
        with open(alert_path, "rb") as alert_file:
            raw_alert = alert_file.read(MAX_ALERT_BYTES + 1)
        if len(raw_alert) > MAX_ALERT_BYTES:
            raise ValueError("alert exceeds maximum permitted size")
        alert = json.loads(raw_alert)
        if not isinstance(alert, dict) or not isinstance(alert.get("rule"), dict):
            raise ValueError("input is not a Wazuh JSON alert")
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"unable to read Wazuh alert: {exc}", file=sys.stderr)
        return 2

    body = json.dumps(alert, separators=(",", ":")).encode("utf-8")
    request = Request(
        webhook_url,
        data=body,
        headers={"Content-Type": "application/json", "X-API-Key": api_token},
        method="POST",
    )
    for attempt in range(1, 6):
        try:
            with urlopen(request, timeout=10) as response:
                if 200 <= response.status < 300:
                    print(f"Sent Wazuh rule {alert['rule'].get('id', 'unknown')} to SentinelAI")
                    return 0
                raise RuntimeError(f"SentinelAI returned HTTP {response.status}")
        except HTTPError as exc:
            # Retry transient server errors; authentication/schema errors must be fixed.
            if exc.code < 500 or attempt == 5:
                print(f"SentinelAI rejected Wazuh alert (HTTP {exc.code})", file=sys.stderr)
                return 1
        except (URLError, TimeoutError, RuntimeError) as exc:
            if attempt == 5:
                print(f"Wazuh alert forwarding failed after retries: {exc}", file=sys.stderr)
                return 1
        time.sleep(min(2 ** (attempt - 1), 16))
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
