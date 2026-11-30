"""Convert scanner-authored rich text to inert readable text; never render HTML."""
from html.parser import HTMLParser
import re


class Text(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts = []
        self.hidden = 0

    def handle_starttag(self, tag, attrs):
        if tag in ('script', 'style'):
            self.hidden += 1
        if not self.hidden and tag in ('p', 'br', 'li', 'div', 'ul', 'ol'):
            self.parts.append('\n')

    def handle_endtag(self, tag):
        if tag in ('script', 'style'):
            self.hidden = max(0, self.hidden - 1)
        if not self.hidden and tag in ('p', 'li', 'div'):
            self.parts.append('\n')

    def handle_data(self, data):
        if not self.hidden:
            self.parts.append(data)


def readable(value):
    if not isinstance(value, str):
        return ''
    # Preserve technical text such as literal comparisons unless markup is present.
    if not re.search(r'</?[a-zA-Z][^>]*>', value):
        return value.strip()
    parser = Text()
    parser.feed(value)
    return '\n'.join(line for line in (re.sub(r'[ \t]+', ' ', p).strip()
                                      for p in ''.join(parser.parts).splitlines()) if line)
