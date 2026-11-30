"""Read HTML and the supported literal PHP token access without executing either."""

import re
from html.parser import HTMLParser

TOKEN = re.compile(r"(?<![{$])\$?\{([a-zA-Z_][a-zA-Z0-9_-]{0,79})\}(?!})")
PHP_OPEN = re.compile(r"<\?(?:php\b|=)|<\?(?!xml\b)", re.IGNORECASE)
PHP_ITEM = re.compile(
    r"(?P<close>\?>)|(?P<heredoc><<<)|/\*[\s\S]*?(?:\*/|\Z)"
    r"|(?://|\#(?!\[))(?:(?!\?>)[^\n])*"
    r"|(?P<post>\$_POST\s*\[\s*(['\"])(?P<token>\{[a-zA-Z_][a-zA-Z0-9_-]{0,79}\})\4\s*\])"
    r"""|"(?:\\[\s\S]|[^"\\])*(?:"|\Z)|'(?:\\[\s\S]|[^'\\])*(?:'|\Z)"""
    r"|\x60(?:\\[\s\S]|[^\x60\\])*(?:\x60|\Z)"
)
DYNAMIC = "\ufdd0"
NAVIGABLE = {"a": "href", "area": "href", "button": "formaction", "form": "action", "input": "formaction"}
ATTRIBUTE = re.compile(r"""([^\t\n\f\r =/>]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+)))?""")


def php_blocks(text):
    """Mask PHP in place, including inside attributes, and keep original line numbers."""
    fragments, reads, gaps = [], [], []
    pos, line = 0, 1
    while (opening := PHP_OPEN.search(text, pos)) is not None:
        prefix = text[pos:opening.start()]
        fragments.append(prefix)
        line += prefix.count("\n")
        gaps.append((line, "php_requires_runtime"))
        end, scanned = len(text), opening.end()
        body_line = line
        for item in PHP_ITEM.finditer(text, scanned):
            body_line += text.count("\n", scanned, item.start())
            if item["post"]:
                token_line = body_line + text.count("\n", item.start(), item.start("token"))
                reads.append((item["token"], token_line, "php_post", None, None))
            if item["close"]:
                end = item.end()
                break
            if item["heredoc"]:
                # Heredoc termination and generated markup require a PHP parser.
                break
            body_line += item[0].count("\n")
            scanned = item.end()
        masked = text[opening.start():end]
        fragments.append(re.sub(r"[^\r\n]", DYNAMIC, masked))
        line += masked.count("\n")
        pos = end
    fragments.append(text[pos:])
    return "".join(fragments), reads, gaps


class Markup(HTMLParser):
    def __init__(self, text):
        super().__init__(convert_charrefs=False)
        self.elements, self.tokens, self.manual, self.bases = [], [], [], []
        self.inert, self.script = 0, None
        masked, reads, gaps = php_blocks(text)
        self.tokens.extend(reads)
        self.manual.extend({"line": line, "reason": reason, "context": "php"} for line, reason in gaps)
        self.feed(masked)
        self.close()

    def scan_tokens(self, text, context, element_id=None, attribute=None):
        line, offset = self.getpos()[0], 0
        for match in TOKEN.finditer(text):
            line += text.count("\n", offset, match.start())
            offset = match.start()
            self.tokens.append((match[0], line, context, element_id, attribute))

    def handle_starttag(self, tag, attrs):
        line = self.getpos()[0]
        values = dict(attrs)
        element_id = values.get("id")
        if tag == "template":
            self.inert += 1
        if self.inert:
            return
        if tag == "script":
            kind = (values.get("type") or "").strip().lower()
            self.script = line if kind not in {"application/json", "application/ld+json", "importmap"} else None
            if self.script and ("src" in values or kind == "module"):
                self.manual.append({"line": line, "reason": "script_requires_runtime", "context": "script"})
                self.script = None
            return
        if tag in {"style"}:
            return
        if tag == "base" and "href" in values:
            self.bases.append(values["href"])
        if tag == "iframe":
            self.manual.append({"line": line, "reason": "iframe_requires_review", "context": tag})
        attribute = NAVIGABLE.get(tag)
        raw = {}
        for match in ATTRIBUTE.finditer(self.get_starttag_text()[len(tag) + 1:-1]):
            name, *parts = match.groups()
            raw.setdefault(name.lower(), []).append(next((part for part in parts if part is not None), ""))
        handlers = [key for key, val in attrs if key.startswith("on") and val]
        template_directive = any(key.startswith(("v-on:", "x-on:", "@", ":", "v-bind:", "v-if", "x-if"))
                                 for key, _ in attrs)
        if attribute:
            self.elements.append({"tag": tag, "line": line, "id": element_id, "attribute": attribute,
                                  "address": values.get(attribute) or "", "raw_addresses": raw.get(attribute, []),
                                  "dynamic": bool(handlers or template_directive),
                                  "marked": "data-binom-offer" in values})
        if handlers or template_directive:
            self.manual.append({"line": line, "element_id": element_id, "reason": "handler_requires_runtime",
                                "context": tag})
        for name, entries in raw.items():
            if name.startswith("on") or name in {"style", "srcdoc"}:
                continue
            for value in entries:
                if not value.lower().lstrip().startswith("javascript:") and DYNAMIC not in value:
                    self.scan_tokens(value, "html_attribute", element_id, name)

    def handle_endtag(self, tag):
        if tag == "template" and self.inert:
            self.inert -= 1
        if tag == "script":
            self.script = None

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        self.handle_endtag(tag)

    def handle_data(self, data):
        if self.inert:
            return
        if self.cdata_elem == "script":
            if self.script and data.strip():
                self.manual.append({"line": self.script, "reason": "script_requires_runtime", "context": "script"})
                self.script = None
        elif self.cdata_elem != "style":
            self.scan_tokens(data, "html_text")
