import time

import httpx


def verify_deployed_endpoints(
    front_url: str,
    api_url: str,
    retries: int = 15,
    delay_sec: int = 4,
    http_client: httpx.Client | None = None,
    sleep_fn=time.sleep,
) -> tuple[bool, str]:
    client = http_client or httpx.Client(timeout=10.0, follow_redirects=True)
    clean_front = front_url.rstrip("/")
    clean_api = api_url.rstrip("/")
    last_error = "aucune reponse"

    for attempt in range(1, retries + 1):
        try:
            front_resp = client.get(f"{clean_front}/")
            if front_resp.status_code != 200 or "Inventaire" not in front_resp.text:
                last_error = f"Front HTTP {front_resp.status_code} (contenu inattendu)"
            else:
                health_resp = client.get(f"{clean_api}/health")
                if health_resp.status_code != 200:
                    last_error = f"API /health HTTP {health_resp.status_code}"
                else:
                    payload = health_resp.json()
                    if payload.get("status") == "ok" and payload.get("database") == "ok":
                        return True, "Front (HTTP 200) et API/PostgreSQL (/health ok) verifies."
                    last_error = f"API /health degrade: {payload}"
        except Exception as exc:
            last_error = str(exc)

        if attempt < retries:
            sleep_fn(delay_sec)

    return False, f"Echec du controle de sante apres {retries} tentatives ({last_error})."
