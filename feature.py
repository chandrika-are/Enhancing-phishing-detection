import ipaddress
import re
import urllib.request
from bs4 import BeautifulSoup
import socket
import requests
import whois
from datetime import date, datetime
import time
from dateutil.parser import parse as date_parse
from urllib.parse import urlparse, parse_qs
import dns.resolver
# Import helpers directly, since the path has spaces and may cause import errors
# from Web page phishing detection.scripts.url_features import count_dots, shortening_service, count_slash
# from Web page phishing detection.scripts.external_features import domain_age

def count_dots(hostname):
    return hostname.count('.')

def shortening_service(full_url):
    import re
    match = re.search('bit\.ly|goo\.gl|shorte\.st|go2l\.ink|x\.co|ow\.ly|t\.co|tinyurl|tr\.im|is\.gd|cli\.gs|'
                      'yfrog\.com|migre\.me|ff\.im|tiny\.cc|url4\.eu|twit\.ac|su\.pr|twurl\.nl|snipurl\.com|'
                      'short\.to|BudURL\.com|ping\.fm|post\.ly|Just\.as|bkite\.com|snipr\.com|fic\.kr|loopt\.us|'
                      'doiop\.com|short\.ie|kl\.am|wp\.me|rubyurl\.com|om\.ly|to\.ly|bit\.do|t\.co|lnkd\.in|'
                      'db\.tt|qr\.ae|adf\.ly|goo\.gl|bitly\.com|cur\.lv|tinyurl\.com|ow\.ly|bit\.ly|ity\.im|'
                      'q\.gs|is\.gd|po\.st|bc\.vc|twitthis\.com|u\.to|j\.mp|buzurl\.com|cutt\.us|u\.bb|yourls\.org|'
                      'x\.co|prettylinkpro\.com|scrnch\.me|filoops\.info|vzturl\.com|qr\.net|1url\.com|tweez\.me|v\.gd|'
                      'tr\.im|link\.zip\.net',
                      full_url)
    if match:
        return 1
    else:
        return 0

def count_slash(full_url):
    return full_url.count('/')

def domain_age(domain):
    import requests, json
    url = domain.split("//")[-1].split("/")[0].split('?')[0]
    show = "https://input.payapi.io/v1/api/fraud/domain/age/" + url
    r = requests.get(show)
    if r.status_code == 200:
        data = r.text
        jsonToPython = json.loads(data)
        result = jsonToPython['result']
        if result == None:
            return -2
        else:
            return result
    else:
        return -1

class FeatureExtraction:
    features = []
    def __init__(self, url):
        self.features = []
        self.url = url
        self.domain = ""
        self.urlparse = ""
        self.response = ""
        self.soup = ""
        self.tld = ""

        try:
            self.response = requests.get(url)
            self.soup = BeautifulSoup(self.response.text, 'html.parser')
        except:
            pass

        try:
            self.urlparse = urlparse(url)
            self.domain = self.urlparse.netloc
            self.tld = self.domain.split('.')[-1]
        except:
            pass

        # Directory, file, params
        path = self.urlparse.path if self.urlparse else ''
        params = self.urlparse.query if self.urlparse else ''
        file_part = path.split('/')[-1] if '/' in path else path
        dir_part = '/'.join(path.split('/')[:-1]) if '/' in path else ''
        param_dict = parse_qs(params)
        param_str = '&'.join([f"{k}={','.join(v)}" for k, v in param_dict.items()])

        # 1. time_domain_activation
        self.features.append(self.time_domain_activation())
        # 2. qty_slash_directory
        self.features.append(dir_part.count('/'))
        # 3. qty_dot_domain
        self.features.append(count_dots(self.domain))
        # 4. tld_present_params
        self.features.append(1 if self.tld and self.tld in param_str else 0)
        # 5. qty_mx_servers
        self.features.append(self.qty_mx_servers())
        # 6. qty_questionmark_directory
        self.features.append(dir_part.count('?'))
        # 7. qty_dollar_file
        self.features.append(file_part.count('$'))
        # 8. tls_ssl_certificate
        self.features.append(self.tls_ssl_certificate())
        # 9. directory_length
        self.features.append(len(dir_part))
        # 10. qty_slash_url
        self.features.append(count_slash(url))
        # 11. qty_hashtag_directory
        self.features.append(dir_part.count('#'))
        # 12. domain_length
        self.features.append(len(self.domain))
        # 13. ttl_hostname
        self.features.append(self.ttl_hostname())
        # 14. qty_nameservers
        self.features.append(self.qty_nameservers())
        # 15. email_in_url
        self.features.append(self.email_in_url())
        # 16. qty_slash_file
        self.features.append(file_part.count('/'))
        # 17. qty_hashtag_params
        self.features.append(param_str.count('#'))
        # 18. qty_questionmark_file
        self.features.append(file_part.count('?'))
        # 19. domain_spf
        self.features.append(self.domain_spf())
        # 20. url_shortened
        self.features.append(shortening_service(url))

        print(self.features)

    def time_domain_activation(self):
        try:
            return domain_age(self.domain)
        except:
            return -1

    def qty_mx_servers(self):
        try:
            answers = dns.resolver.resolve(self.domain, 'MX')
            return len(answers)
        except:
            return 0

    def tls_ssl_certificate(self):
        try:
            parsed = urlparse(self.url)
            if parsed.scheme == 'https':
                return 1
            return 0
        except:
            return 0

    def ttl_hostname(self):
        try:
            answers = dns.resolver.resolve(self.domain, 'A')
            return answers.rrset.ttl if answers.rrset else 0
        except:
            return 0

    def qty_nameservers(self):
        try:
            answers = dns.resolver.resolve(self.domain, 'NS')
            return len(answers)
        except:
            return 0

    def email_in_url(self):
        try:
            if re.search(r"[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+", self.url):
                return 1
            return 0
        except:
            return 0

    def domain_spf(self):
        try:
            answers = dns.resolver.resolve(self.domain, 'TXT')
            for rdata in answers:
                if 'v=spf1' in str(rdata):
                    return 1
            return 0
        except:
            return 0

    def get_features_list(self):
        return self.features

print("Stored Features Successfully")