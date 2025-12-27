import ipaddress

def load_blocklist(path: str):
    """
    Loads a blocklist file containing:
    - single IPs (e.g., 8.8.8.8)
    - CIDR ranges (e.g., 1.2.3.0/24)

    Lines starting with # or empty lines are ignored.
    Returns a list of ipaddress objects.
    """
    entries = []
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue

            # FireHOL/Spamhaus lists can include extra fields; keep first token
            token = line.split()[0]

            try:
                if "/" in token:
                    entries.append(ipaddress.ip_network(token, strict=False))
                else:
                    entries.append(ipaddress.ip_address(token))
            except ValueError:
                # ignore invalid lines
                continue
    return entries


def check_ip(ip_str: str, blocklist) -> bool:
    """
    Returns True if ip_str matches:
    - an exact blocked IP
    - OR falls inside a blocked CIDR range
    """
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return False

    for item in blocklist:
        if isinstance(item, (ipaddress.IPv4Network, ipaddress.IPv6Network)):
            if ip_obj in item:
                return True
        else:
            if ip_obj == item:
                return True

    return False
