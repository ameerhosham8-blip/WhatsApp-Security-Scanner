print("WhatsApp Security Scanner v2.0")
from urllib.parse import urlparse
import re
import ipaddress

def scan_url(url):
    print("\n=== WhatsApp Security Scanner ===")

    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    parsed = urlparse(url)
    host = parsed.hostname or ""
    risks = []

    if parsed.scheme != "https":
        risks.append("Connection is not HTTPS")

    try:
        ipaddress.ip_address(host)
        risks.append("URL uses an IP address")
    except ValueError:
        pass

    if "@" in url:
        risks.append("Contains @ symbol")

    if len(url) > 100:
        risks.append("Unusually long URL")

    if host.startswith("xn--") or ".xn--" in host:
        risks.append("Contains internationalized domain")

    suspicious_words = [
        "login", "verify", "free",
        "gift", "password", "account"
    ]

    if any(word in url.lower() for word in suspicious_words):
        risks.append("Contains suspicious keywords")

    print("Website:", host)

    if risks:
        print("\nWarnings:")
        for risk in risks:
            print("[-]", risk)
        print("\nResult: Needs further checking")
    else:
        print("\nNo obvious warning detected.")
        print("This does NOT guarantee safety.")

if __name__ == "__main__":
    link = input("Enter URL to scan: ")
    scan_url(link)
  
print("WhatsApp Security Scanner v2.0")
