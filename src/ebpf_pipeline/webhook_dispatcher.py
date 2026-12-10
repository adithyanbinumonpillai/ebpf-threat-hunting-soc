
"""Best-effort delivery of behavioral alerts to an n8n webhook."""

import json
from urllib.error import URLError
from urllib.request import Request, urlopen


def dispatch_alert(alert, webhook_url, timeout=5, webhook_token=None):
    """
    Send one alert to n8n.

    Returns:
        True  - webhook accepted the request (2xx response).
        False - delivery failed.
        None  - no webhook URL was configured.
    """
    if not webhook_url:
        return None

    if not webhook_token:
        return False

    payload = json.dumps(alert, ensure_ascii=False).encode("utf-8")

    request = Request(
        webhook_url,
        data=payload,
        headers={
            "Content-Type": "application/json",
            "X-Alert-ID": str(alert.get("alert_id", "")),
            "X-SOC-Webhook-Token": webhook_token,
        },
        method="POST",
    )

    try:
        with urlopen(request, timeout=timeout) as response:
            status = response.getcode()
            return 200 <= status < 300

    except (URLError, TimeoutError, OSError, ValueError):
        return False
