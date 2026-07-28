import re
import numpy as np
import pandas as pd
from sklearn.base import BaseEstimator, TransformerMixin

# List of suspicious indicators
SUSPICIOUS_TLDS = [".xyz", ".top", ".tk", ".click", ".club", ".work", ".info", ".zip", ".gq", ".ml", ".cf"]
URL_SHORTENERS = ["bit.ly", "tinyurl.com", "goo.gl", "is.gd", "t.co", "ow.ly", "buff.ly"]
LOGIN_KEYWORDS = ["login", "verify", "signin", "auth", "confirm", "account", "bank", "secure", "credential", "reset"]
URGENT_KEYWORDS = [
    "urgent", "immediately", "suspended", "unauthorized", "password", "security alert",
    "verify", "action required", "locked", "expire", "final notice", "kyc", "overdue",
    "attention", "warn", "terminate", "risk", "cancel"
]

class EmailFeatureExtractor(BaseEstimator, TransformerMixin):
    """
    Custom Scikit-Learn transformer that extracts domain, URL, urgency, and formatting features
    from raw email text.
    """
    def __init__(self):
        self.feature_names = [
            "url_count",
            "has_ip_url",
            "has_suspicious_tld",
            "has_url_shortener",
            "has_at_symbol_in_url",
            "has_login_keyword_in_url",
            "http_ratio",
            "urgent_word_count",
            "capital_ratio",
            "exclamation_count",
            "currency_symbol_count"
        ]

    def fit(self, X, y=None):
        return self

    def _extract_single(self, text):
        text_str = str(text) if pd.notnull(text) else ""
        
        # 1. URL Extraction
        urls = re.findall(r'https?://[^\s<>"]+', text_str, re.IGNORECASE)
        url_count = len(urls)

        # 2. IP Address in URL
        has_ip_url = 0
        ip_pattern = r'https?://(?:\d{1,3}\.){3}\d{1,3}'
        if any(re.search(ip_pattern, url) for url in urls):
            has_ip_url = 1

        # 3. Suspicious TLDs
        has_suspicious_tld = 0
        for url in urls:
            if any(url.lower().endswith(tld) or (tld + "/") in url.lower() or (tld + "?") in url.lower() for tld in SUSPICIOUS_TLDS):
                has_suspicious_tld = 1
                break

        # 4. URL Shortener
        has_url_shortener = 0
        for url in urls:
            if any(shortener in url.lower() for shortener in URL_SHORTENERS):
                has_url_shortener = 1
                break

        # 5. @ Symbol in URL
        has_at_symbol_in_url = 1 if any("@" in url for url in urls) else 0

        # 6. Login Keywords in URL Path
        has_login_keyword_in_url = 0
        for url in urls:
            if any(kw in url.lower() for kw in LOGIN_KEYWORDS):
                has_login_keyword_in_url = 1
                break

        # 7. Insecure HTTP Ratio
        http_urls = [u for u in urls if u.lower().startswith("http://")]
        http_ratio = (len(http_urls) / url_count) if url_count > 0 else 0.0

        # 8. Urgent Phishing Keywords
        text_lower = text_str.lower()
        urgent_word_count = sum(text_lower.count(kw) for kw in URGENT_KEYWORDS)

        # 9. Capitalization Ratio
        alpha_chars = [c for c in text_str if c.isalpha()]
        capital_ratio = (sum(1 for c in alpha_chars if c.isupper()) / len(alpha_chars)) if len(alpha_chars) > 0 else 0.0

        # 10. Exclamation Mark Count
        exclamation_count = text_str.count("!")

        # 11. Currency Symbol Count
        currency_symbol_count = sum(text_str.count(sym) for sym in ["$", "€", "£", "BTC", "USD"])

        return [
            url_count,
            has_ip_url,
            has_suspicious_tld,
            has_url_shortener,
            has_at_symbol_in_url,
            has_login_keyword_in_url,
            http_ratio,
            urgent_word_count,
            capital_ratio,
            exclamation_count,
            currency_symbol_count
        ]

    def transform(self, X):
        features = [self._extract_single(x) for x in X]
        return np.array(features)

    def get_feature_names_out(self, input_features=None):
        return np.array(self.feature_names)

def extract_threat_indicators(email_text):
    """
    Helper utility for backend API to highlight specific threat indicators found in an email.
    """
    text_str = str(email_text)
    urls = re.findall(r'https?://[^\s<>"]+', text_str, re.IGNORECASE)
    indicators = []

    ip_pattern = r'https?://(?:\d{1,3}\.){3}\d{1,3}'
    for url in urls:
        if re.search(ip_pattern, url):
            indicators.append(f"IP address used in link target: {url}")
        for tld in SUSPICIOUS_TLDS:
            if tld in url.lower():
                indicators.append(f"Suspicious high-risk domain extension ({tld}): {url}")
        for shortener in URL_SHORTENERS:
            if shortener in url.lower():
                indicators.append(f"Obfuscated link shortener ({shortener}): {url}")
        if "@" in url:
            indicators.append(f"Obfuscated @ credential redirection in link: {url}")
        if any(kw in url.lower() for kw in LOGIN_KEYWORDS):
            indicators.append(f"Authentication/Login keyword embedded in link path: {url}")

    text_lower = text_str.lower()
    detected_urgent = [kw for kw in URGENT_KEYWORDS if kw in text_lower]
    if detected_urgent:
        indicators.append(f"High urgency / pressure phrasing detected: {', '.join(set(detected_urgent[:4]))}")

    if text_str.count("!") >= 3:
        indicators.append("Excessive exclamation mark usage (psychological pressure tactics)")

    return {
        "urls": urls,
        "threat_indicators": indicators
    }
