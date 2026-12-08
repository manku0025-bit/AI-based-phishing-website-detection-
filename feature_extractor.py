import re
import urllib.parse

# Known multi-part Top-Level Domains (SLD + ccTLD) for accurate subdomain count
MULTI_PART_TLDS = {
    'gov.in', 'co.in', 'nic.in', 'ac.in', 'edu.in', 'net.in', 'org.in', 'res.in',
    'co.uk', 'gov.uk', 'ac.uk', 'org.uk', 'me.uk', 'ltd.uk',
    'com.au', 'gov.au', 'edu.au', 'org.au', 'net.au',
    'co.jp', 'ne.jp', 'ac.jp', 'gob.es', 'com.br', 'gov.br', 'co.nz'
}

# Official trusted government, educational, and military TLD extensions
TRUSTED_TLDS = (
    '.gov', '.gov.in', '.nic.in', '.edu', '.ac.in', '.edu.in',
    '.gov.uk', '.gov.au', '.mil', '.gob.es', '.gov.br', '.gov.nz'
)

# List of known URL shortener domains
SHORTENER_DOMAINS = {
    'bit.ly', 'goo.gl', 'tinyurl.com', 't.co', 'is.gd', 'cli.gs', 
    'yfrog.com', 'migre.me', 'ff.im', 'tiny.cc', 'url4.eu', 'twit.ac',
    'su.pr', 'twurl.nl', 'snipurl.com', 'short.to', 'BudURL.com',
    'ping.fm', 'post.ly', 'Just.as', 'bkite.com', 'snipr.com', 'fic.kr',
    'loopt.us', 'to.ly', 'ayt.vit', 'sharein.com', 'ow.ly'
}

# Sensitive/suspicious keywords frequently used in phishing URLs
SUSPICIOUS_KEYWORDS = [
    'login', 'signin', 'bank', 'banking', 'account', 'update', 'verify', 
    'verification', 'secure', 'security', 'webscr', 'ebayisapi', 'paypal', 
    'password', 'credential', 'confirm', 'wallet', 'admin', 'service', 'client',
    'phish', 'phishing', 'test', 'lab', 'malicious', 'fake', 'fraud', 'clone',
    'cheat', 'hack', 'exploit', 'attack', 'danger', 'threat', 'malware'
]

# High-risk / Testing TLD extensions frequently used in phishing labs or malicious sites
SUSPICIOUS_TLDS = (
    '.test', '.phish', '.fake', '.invalid', '.local', '.xyz', '.top', '.site',
    '.info', '.click', '.link', '.zip', '.mov', '.tk', '.ml', '.ga', '.cf',
    '.gq', '.club', '.work', '.vip', '.kim', '.party', '.download'
)

def parse_url_safely(url_str: str):
    """Ensure URL has scheme for urllib.parse, default to http:// if missing."""
    url_str = url_str.strip()
    if not url_str.startswith(('http://', 'https://')):
        url_str = 'http://' + url_str
    try:
        parsed = urllib.parse.urlparse(url_str)
        return parsed, url_str
    except Exception:
        parsed = urllib.parse.urlparse('http://' + url_str)
        return parsed, url_str

def extract_features(url_str: str) -> dict:
    """
    Extracts lexical and structural features from a URL string.
    Returns a dictionary of raw features, human-readable explanations, and risk flags.
    """
    url_str = url_str.strip()
    parsed, full_url = parse_url_safely(url_str)
    domain = parsed.netloc.lower()
    
    # Remove port if present in domain
    if ':' in domain:
        domain = domain.split(':')[0]
        
    path_and_query = parsed.path + '?' + parsed.query
    
    # 1. URL Length
    url_length = len(full_url)
    
    # 2. Character Counts
    num_dots = full_url.count('.')
    num_hyphens = full_url.count('-')
    num_at = full_url.count('@')
    num_question = full_url.count('?')
    num_equal = full_url.count('=')
    num_slash = full_url.count('/')
    
    # 3. IP Address in Domain
    ip_pattern = r'^(?:\d{1,3}\.){3}\d{1,3}$'
    has_ip = 1 if re.match(ip_pattern, domain) else 0
    
    # 4. HTTPS protocol check
    has_https = 1 if parsed.scheme.lower() == 'https' else 0
    
    # 5. Subdomains count with multi-part TLD awareness
    domain_parts = [p for p in domain.split('.') if p]
    is_multi_tld = any(domain.endswith('.' + tld) for tld in MULTI_PART_TLDS)
    root_parts_count = 3 if is_multi_tld else 2

    if len(domain_parts) > root_parts_count:
        num_subdomains = len(domain_parts) - root_parts_count
    else:
        num_subdomains = 0
        
    # 6. URL Shortener Check
    is_shortened = 1 if domain in SHORTENER_DOMAINS else 0
    
    # 7. Suspicious Keywords Count
    lowered_url = full_url.lower()
    suspicious_keywords_found = [kw for kw in SUSPICIOUS_KEYWORDS if kw in lowered_url]
    suspicious_keywords_count = len(suspicious_keywords_found)
    
    # 8. Prefix / Suffix in Domain (e.g. paypal-security-update.com)
    prefix_suffix = 1 if '-' in domain else 0
    
    # 9. Digit counts and ratio
    num_digits = sum(c.isdigit() for c in full_url)
    digit_ratio = round(num_digits / max(url_length, 1), 4)

    # 10. Official Trusted Government / Educational TLD Flag
    is_trusted_tld = 1 if domain.endswith(TRUSTED_TLDS) else 0
    
    # 11. Suspicious / Non-standard TLD Check (.test, .phish, .xyz, etc.)
    is_suspicious_tld = 1 if any(domain.endswith(tld) for tld in SUSPICIOUS_TLDS) else 0
    
    # Feature dictionary matching ML model input vector format
    feature_dict = {
        'url_length': url_length,
        'num_dots': num_dots,
        'num_hyphens': num_hyphens,
        'num_at': num_at,
        'num_question': num_question,
        'num_equal': num_equal,
        'num_slash': num_slash,
        'has_ip': has_ip,
        'has_https': has_https,
        'num_subdomains': num_subdomains,
        'is_shortened': is_shortened,
        'suspicious_keywords_count': suspicious_keywords_count,
        'prefix_suffix': prefix_suffix,
        'num_digits': num_digits,
        'digit_ratio': digit_ratio,
        'is_trusted_tld': is_trusted_tld,
        'is_suspicious_tld': is_suspicious_tld
    }
    
    # Risk flags for frontend explanation panel
    risk_signals = []
    
    if is_trusted_tld:
        risk_signals.append({'level': 'safe', 'title': 'Official Trusted TLD (.gov / .edu)', 'desc': 'Domain belongs to an official government or educational extension.'})
    if is_suspicious_tld:
        risk_signals.append({'level': 'danger', 'title': 'High-Risk / Phishing TLD (.test / .phish)', 'desc': 'Domain uses a TLD extension (.test, .phish, .xyz) associated with phishing labs or untrusted sites.'})
    if url_length > 75:
        risk_signals.append({'level': 'warning', 'title': 'Long URL Length', 'desc': f'URL is {url_length} characters long, which is common in obfuscated phishing links.'})
    if has_ip:
        risk_signals.append({'level': 'danger', 'title': 'Raw IP Address Used', 'desc': 'The domain uses an IP address directly instead of a registered domain name.'})
    if not has_https:
        risk_signals.append({'level': 'warning', 'title': 'No HTTPS Encryption', 'desc': 'The connection uses unencrypted HTTP protocol.'})
    if num_at > 0:
        risk_signals.append({'level': 'danger', 'title': '@ Symbol in URL', 'desc': 'The @ symbol can be used to trick browsers into ignoring preceding credentials.'})
    if prefix_suffix:
        risk_signals.append({'level': 'warning', 'title': 'Hyphen in Domain Name', 'desc': 'Phishing sites often use hyphens in domain names to impersonate brands (e.g. paypal-verify.com).'})
    if is_shortened:
        risk_signals.append({'level': 'warning', 'title': 'Shortened URL Service', 'desc': 'URL uses a shortening service that hides the real target destination.'})
    if suspicious_keywords_found and not is_trusted_tld:
        risk_signals.append({'level': 'warning', 'title': 'Sensitive Keywords Found', 'desc': f'Found sensitive keywords: {", ".join(suspicious_keywords_found[:3])}'})
    if num_subdomains >= 2:
        risk_signals.append({'level': 'warning', 'title': 'Multiple Subdomains', 'desc': f'Found {num_subdomains} subdomains, which can mask the true root domain.'})
        
    if not risk_signals or (is_trusted_tld and len([s for s in risk_signals if s['level'] in ('danger', 'warning')]) == 0):
        risk_signals.append({'level': 'safe', 'title': 'Clean URL Structure', 'desc': 'No suspicious lexical anomalies detected in URL syntax.'})

    return {
        'url': full_url,
        'domain': domain,
        'features': feature_dict,
        'risk_signals': risk_signals,
        'keywords_found': suspicious_keywords_found
    }

FEATURE_NAMES = [
    'url_length', 'num_dots', 'num_hyphens', 'num_at', 'num_question',
    'num_equal', 'num_slash', 'has_ip', 'has_https', 'num_subdomains',
    'is_shortened', 'suspicious_keywords_count', 'prefix_suffix',
    'num_digits', 'digit_ratio', 'is_trusted_tld', 'is_suspicious_tld'
]
