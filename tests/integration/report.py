import json
import subprocess
import sys
import tempfile
from html.parser import HTMLParser
from pathlib import Path


class Shell(HTMLParser):
    def __init__(self):
        super().__init__()
        self.stack = []
        self.tags = []
        self.payload = ""

    def handle_starttag(self, tag, attrs):
        self.tags.append(tag)
        assert not {"src", "href", "srcset", "action", "poster", "data"}.intersection(dict(attrs))
        if tag != "meta":
            self.stack.append(tag)

    def handle_endtag(self, tag):
        assert self.stack.pop() == tag

    def handle_data(self, data):
        if self.stack and self.stack[-1] == "script" and self.tags.count("script") == 1:
            self.payload += data


with tempfile.TemporaryDirectory() as folder:
    name = subprocess.check_output([sys.argv[1], folder], text=True).strip()
    path = Path(folder, name)
    html = path.read_text(encoding="utf-8")
    raw = path.with_suffix(".json").read_text(encoding="utf-8")
    assert len(list(Path(folder).glob("*.html"))) == 2
    assert len(list(Path(folder).glob("*.json"))) == 2
    shell = Shell()
    shell.feed(html)
    shell.close()
    assert not shell.stack and shell.payload == raw
    assert shell.tags.count("button") == shell.tags.count("svg") == 8
    assert shell.tags.count("script") == 2 and "default-src 'none'" in html
    assert "url(" not in html and "@import" not in html and "fetch(" not in html
    report = json.loads(raw)
    assert list(report) == ["schema", "process", "jvm", "verdict", "incomplete", "confirmed", "stages", "cases"]
    assert report["schema"] == 1 and report["process"] == 'odd"名<script>&.exe'
    assert report["incomplete"] and report["verdict"] == "CLEAN" and report["confirmed"] == 0
    assert [item["category"] for item in report["cases"]] == [None, "not_verified", None]
    assert report["cases"][1]["support"][0]["available"] is False
