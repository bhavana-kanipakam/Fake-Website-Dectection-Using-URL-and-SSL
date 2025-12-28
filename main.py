import re
import ssl
import socket
import datetime
import tldextract
from urllib.parse import urlparse

def url_features(url):
    features = {}
    features['url_length'] = len(url)
    features['has_ip'] = bool(re.search(r'\d+\.\d+\.\d+\.\d+', url))
    features['has_special_chars'] = bool(re.search(r'[@_-]', url))
    features['suspicious_words'] = any(word in url.lower()
                                        for word in ['login', 'verify', 'secure', 'update', 'bank'])
    features['num_dots'] = url.count('.')
    return features

def ssl_features(url):
    ssl_data = {'https': False, 'cert_age_days': 0}
    parsed = urlparse(url)

    if parsed.scheme == "https":
        ssl_data['https'] = True
        try:
            hostname = parsed.netloc
            context = ssl.create_default_context()
            with socket.create_connection((hostname, 443), timeout=5) as sock:
                with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                    cert = ssock.getpeercert()
                    start = datetime.datetime.strptime(cert['notBefore'], "%b %d %H:%M:%S %Y %Z")
                    end = datetime.datetime.strptime(cert['notAfter'], "%b %d %H:%M:%S %Y %Z")
                    ssl_data['cert_age_days'] = (end - start).days
        except:
            pass
    return ssl_data

def classify_website(url):
    url_feat = url_features(url)
    ssl_feat = ssl_features(url)
    score = 0

    if url_feat['url_length'] > 75: score += 1
    if url_feat['has_ip']: score += 2
    if url_feat['has_special_chars']: score += 1
    if url_feat['suspicious_words']: score += 2
    if url_feat['num_dots'] > 4: score += 1
    if not ssl_feat['https']: score += 2
    if ssl_feat['cert_age_days'] < 30: score += 1

    if score <= 2:
        return "SAFE", "LOW"
    elif score <= 5:
        return "SUSPICIOUS", "MEDIUM"
    else:
        return "FAKE", "HIGH"

print("\n🔐 Fake Website Detection Using URL & SSL Analysis 🔐\n")
url = input("Enter Website URL: ")
status, risk = classify_website(url)

print("\nWebsite Status:", status)
print("Risk Level:", risk)
