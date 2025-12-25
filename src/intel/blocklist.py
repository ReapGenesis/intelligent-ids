def load_blocklist(path):
    """
    Load IP addresses from a text-based blocklist.
    Each line contains one IP address.
    """
    with open(path, "r") as f:
        return set(line.strip() for line in f if line.strip())


def check_ip(ip, blocklist):
    """
    Check if an IP exists in the blocklist.
    """
    return ip in blocklist
