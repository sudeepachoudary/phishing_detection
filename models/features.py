import re
from urllib.parse import urlparse

def extract_features(url):
    features = {}
    features['url_length'] = len(url)
    features['has_http'] = 1 if 'http:' in url else 0
    features['has_https'] = 1 if 'https:' in url else 0
    features['num_dots'] = url.count('.')
    features['has_at'] = 1 if '@' in url else 0
    features['has_dash'] = 1 if '-' in url else 0
    features['num_slashes'] = url.count('/')
    features['num_digits'] = sum(c.isdigit() for c in url)
    features['num_letters'] = sum(c.isalpha() for c in url)

    # Domain length
    parsed = urlparse(url)
    domain = parsed.netloc
    features['domain_length'] = len(domain)

    # Suspicious words
    suspicious_words_list = ['login', 'bank', 'paypal', 'secure', 'account', 'update', 'free', 'win', 'password']
    features['has_suspicious_words'] = 1 if any(word in url.lower() for word in suspicious_words_list) else 0

    # IP address in URL
    features['has_ip'] = 1 if re.match(r'\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b', url) else 0

    # Find suspicious words in URL
    detected_words = [word for word in suspicious_words_list if word in url.lower()]

    return features, detected_words
