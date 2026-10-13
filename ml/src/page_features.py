"""Versioned, bounded URL/DOM features; never reads form values or visits URLs."""
import math
import re
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

COUNTS = ('forms', 'passwords', 'inputs', 'hidden_inputs', 'links', 'iframes', 'scripts',
          'external_forms', 'insecure_forms', 'empty_forms', 'external_links')
URL_NAMES = ('url_length', 'host_length', 'path_length', 'query_length', 'host_dots',
             'host_hyphens', 'host_digit_fraction', 'url_percent', 'path_depth',
             'https', 'ip_host', 'userinfo', 'punycode', 'url_keywords')
NAMES = URL_NAMES + COUNTS + ('external_form_ratio', 'external_link_ratio', 'context_available')


def normalize_url(url):
    value = url.strip(' \t\n\r\0\v')
    return value if '://' in value else 'https://' + value


def valid_context(context):
    return (isinstance(context, dict) and type(context.get('version')) is int and context['version'] == 1
            and all(isinstance(context.get(k), (int, float)) and not isinstance(context[k], bool)
                    and math.isfinite(context[k]) and 0 <= context[k] <= 10000 for k in COUNTS)
            and context['external_forms'] <= context['forms']
            and context['insecure_forms'] <= context['forms']
            and context['empty_forms'] <= context['forms']
            and context['external_links'] <= context['links']
            and context['passwords'] + context['hidden_inputs'] <= context['inputs'])


def features(url, context):
    url = normalize_url(url)
    p = urlsplit(url); host = (p.hostname or '').lower().rstrip('.')
    available = valid_context(context)
    c = context if available else dict.fromkeys(COUNTS, 0)
    counts = [math.log1p(min(c[k], 1000)) / math.log(1001) for k in COUNTS]
    size = lambda value: len(value.encode('utf-8'))
    return [min(size(url), 2000)/200, min(size(host), 300)/100,
            min(size(p.path), 2000)/200, min(size(p.query), 2000)/200,
            min(host.count('.'), 20)/10, min(host.count('-'), 20)/10,
            sum(ch.isascii() and ch.isdigit() for ch in host)/max(size(host), 1),
            min(url.count('%'), 20)/10, min(sum(bool(s) for s in p.path.split('/')), 20)/10,
            float(p.scheme.lower() == 'https'),
            float(bool(re.fullmatch(r'[0-9.]+', host)) or ':' in host),
            float('@' in p.netloc), float('xn--' in host),
            min(len(re.findall(r'login|signin|verify|secure|account|password|update|auth|wallet', url.lower())), 10)/5,
            *counts, c['external_forms']/max(c['forms'], 1),
            c['external_links']/max(c['links'], 1), float(available)]


class PageParser(HTMLParser):
    """Static approximation; scripts/CSS are not executed. Browser uses the live DOM."""
    def __init__(self, url):
        super().__init__(convert_charrefs=True)
        self.url = self.base = url
        self.context = dict(version=1, **dict.fromkeys(COUNTS, 0))
        self.parts = []; self.characters = 0; self.stack = []; self.destinations = []; self.has_base = False

    def destination(self, value):
        try:
            p = urlsplit(urljoin(self.base, value)); page = urlsplit(self.url)
            external = (p.scheme.lower(), p.hostname, p.port or (443 if p.scheme == 'https' else 80)) != (
                page.scheme.lower(), page.hostname, page.port or (443 if page.scheme == 'https' else 80))
            return external, p.scheme == 'http'
        except ValueError:
            return False, False

    def handle_starttag(self, tag, attrs):
        a = dict(attrs); c = self.context
        if tag == 'base' and a.get('href') is not None and not self.has_base:
            self.base = urljoin(self.url, a['href'])
            self.has_base = True
        if tag == 'form':
            c['forms'] += 1; action = a.get('action') or ''
            # Missing/empty action submits to the current page, regardless of <base>.
            self.destinations.append(('form', action))
            c['empty_forms'] += not bool(action.strip())
        elif tag == 'input':
            c['inputs'] += 1
            c['passwords'] += (a.get('type') or '').lower() == 'password'
            c['hidden_inputs'] += (a.get('type') or '').lower() == 'hidden'
        elif tag == 'a' and a.get('href') is not None:
            c['links'] += 1; self.destinations.append(('link', a['href']))
        elif tag == 'iframe': c['iframes'] += 1
        elif tag == 'script': c['scripts'] += 1
        hidden = bool(self.stack and self.stack[-1][1]) or tag in ('script', 'style', 'noscript', 'template', 'head') or 'hidden' in a or a.get('aria-hidden') == 'true'
        if tag not in ('area', 'base', 'br', 'col', 'embed', 'hr', 'img', 'input', 'link', 'meta', 'param', 'source', 'track', 'wbr'):
            self.stack.append((tag, hidden))

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs); self.handle_endtag(tag)

    def handle_endtag(self, tag):
        for i in range(len(self.stack)-1, -1, -1):
            if self.stack[i][0] == tag:
                del self.stack[i:]; break

    def handle_data(self, data):
        if self.characters < 150000 and not (self.stack and self.stack[-1][1]):
            self.parts.append(data[:150000-self.characters]); self.characters += len(self.parts[-1])

    def result(self):
        c = self.context.copy()
        for kind, value in self.destinations:
            external, insecure = self.destination(value) if value or kind != 'form' else (False, urlsplit(self.url).scheme == 'http')
            if kind == 'form':
                c['external_forms'] += external; c['insecure_forms'] += insecure
            else: c['external_links'] += external
        # Counts are bounded together; over-limit documents abstain rather than fabricate ratios.
        if not valid_context(c): c = None
        return ' '.join(' '.join(self.parts).split())[:150000], c


def extract_page(url, html, text_needed=True):
    url = normalize_url(url)
    # Parse archived HTML without network access or scripts; recovery may differ from Chromium.
    from lxml import html as lh
    try:
        root = lh.document_fromstring(html or '<html></html>', parser=lh.HTMLParser(no_network=True, recover=True, huge_tree=True))
    except (ValueError, __import__('lxml').etree.ParserError):
        return '', None
    for element in root.xpath('//template|//noscript'):
        element.drop_tree()
    parser = PageParser(url)
    # Feed structural tags only: no Python parsing of huge style/script bodies.
    for element in root.iter():
        if isinstance(element.tag, str):
            parser.handle_starttag(element.tag.lower(), list(element.attrib.items()))
            parser.handle_endtag(element.tag.lower())
    _, context = parser.result()
    if not text_needed: return '', context
    for element in root.xpath('//script|//style|//head|//*[@hidden or @aria-hidden="true"]'):
        if element.getparent() is not None: element.drop_tree()
    body = root.find('body')
    text = ' '.join((body if body is not None else root).itertext())
    return ' '.join(text.split())[:150000], context
