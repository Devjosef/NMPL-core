import ipaddress
import json
import logging
import urllib.request
import urllib.error

logger = logging.getLogger("nmpl.diagnostics")

CYMRU_TIMEOUT_SEC = 2.0
RDAP_TIMEOUT_SEC = 3.0
RDAP_BOOTSTRAP_URL = "https://rdap.org/ip/{ip}"

_enrichment_cache = {}
GLOBAL_RESOLVER = None
DNSPYTHON_AVAILABLE = False

try:
    import dns.resolver

    GLOBAL_RESOLVER = dns.resolver.Resolver()
    GLOBAL_RESOLVER.timeout = CYMRU_TIMEOUT_SEC
    GLOBAL_RESOLVER.lifetime = CYMRU_TIMEOUT_SEC
    DNSPYTHON_AVAILABLE = True
except ImportError:
    logger.warning(
        "dnspython is not installed down-system. Falling back exclusively to RDAP infrastructure queries."
    )


def _is_private_or_reserved(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
        return addr.is_private or addr.is_reserved or addr.is_loopback or addr.is_link_local
    except ValueError:
        return True


def _extract_primary_asn(raw_asn: str) -> str | None:
    if not raw_asn:
        return None
    for token in raw_asn.replace(",", " ").split():
        cleaned = token.lstrip("ASas").strip()
        if cleaned.isdigit():
            return cleaned
    return None


def _cymru_lookup(ip: str):
    if not DNSPYTHON_AVAILABLE or GLOBAL_RESOLVER is None:
        return None

    try:
        octets = ip.split(".")
        if len(octets) != 4:
            return None

        reversed_ip = ".".join(reversed(octets))
        query_name = f"{reversed_ip}.origin.asn.cymru.com"
        answers = GLOBAL_RESOLVER.resolve(query_name, "TXT")

        txt = answers[0].to_text().strip('"')
        parts = [p.strip() for p in txt.split("|")]
        if len(parts) < 3:
            return None

        primary_asn = _extract_primary_asn(parts[0])
        if not primary_asn:
            return None

        return {"asn": primary_asn, "prefix": parts[1], "country": parts[2]}
    except Exception as e:
        logger.debug(f"Team Cymru DNS origin query failed for target IP [{ip}] due to error: {e}")
        return None


def _cymru_asn_name(asn: str):
    if not DNSPYTHON_AVAILABLE or GLOBAL_RESOLVER is None:
        return None

    primary_asn = _extract_primary_asn(asn)
    if not primary_asn:
        return None

    try:
        answers = GLOBAL_RESOLVER.resolve(f"AS{primary_asn}.asn.cymru.com", "TXT")
        txt = answers[0].to_text().strip('"')
        parts = [p.strip() for p in txt.split("|")]
        return parts[-1] if parts else None
    except Exception as e:
        logger.debug(f"Team Cymru DNS description query failed for AS [{primary_asn}] due to error: {e}")
        return None


def _rdap_lookup(ip: str):
    try:
        url = RDAP_BOOTSTRAP_URL.format(ip=ip)
        req = urllib.request.Request(url, headers={"Accept": "application/rdap+json"})
        with urllib.request.urlopen(req, timeout=RDAP_TIMEOUT_SEC) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, json.JSONDecodeError) as e:
        logger.debug(f"RDAP bootstrap lookup failed for IP [{ip}] due to network/parsing error: {e}")
        return None
    except Exception as e:
        logger.debug(f"RDAP bootstrap encountered unexpected structural error for IP [{ip}]: {e}")
        return None

    org_name = None
    for entity in data.get("entities", []):
        if not isinstance(entity, dict):
            continue
        vcard = entity.get("vcardArray")
        if isinstance(vcard, list) and len(vcard) > 1 and isinstance(vcard[1], list):
            for field in vcard[1]:
                if isinstance(field, list) and len(field) > 3 and field[0] == "fn" and field[3]:
                    org_name = str(field[3])
                    break
        if org_name:
            break
    if not org_name:
        raw_name = data.get("name")
        if raw_name:
            org_name = str(raw_name)

    return {"asn": None, "org": org_name, "country": data.get("country")}


def enrich_hop(ip: str) -> dict:
    if ip in _enrichment_cache:
        return _enrichment_cache[ip]

    if not ip or ip == "???" or _is_private_or_reserved(ip):
        result = {"status": "unavailable", "org": None, "asn": None, "country": None, "source": None}
        _enrichment_cache[ip] = result
        return result

    cymru = _cymru_lookup(ip)
    if cymru:
        org_name = _cymru_asn_name(cymru["asn"]) or None
        if org_name:
            result = {
                "status": "confirmed",
                "org": org_name,
                "asn": cymru["asn"],
                "country": cymru.get("country"),
                "source": "cymru",
            }
            _enrichment_cache[ip] = result
            return result

    rdap = _rdap_lookup(ip)
    if rdap and rdap.get("org"):
        result = {
            "status": "confirmed",
            "org": rdap["org"],
            "asn": rdap.get("asn"),
            "country": rdap.get("country"),
            "source": "rdap",
        }
        _enrichment_cache[ip] = result
        return result

    result = {"status": "unavailable", "org": None, "asn": None, "country": None, "source": None}
    _enrichment_cache[ip] = result
    return result


def enrich_hops(hops: list) -> list:
    enriched = []
    for hop in hops:
        hop_copy = dict(hop)
        try:
            hop_copy["enrichment"] = enrich_hop(hop.get("host", ""))
        except Exception as e:
            logger.warning(f"Execution halted on hop execution index [{hop.get('hop')}] due to critical error: {e}")
            hop_copy["enrichment"] = {"status": "unavailable", "org": None, "asn": None, "country": None, "source": None}
        enriched.append(hop_copy)
    return enriched
