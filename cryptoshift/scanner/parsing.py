"""Bound JSON nesting before entering the platform JSON decoder."""
import json
import re
from xml.etree import ElementTree

from .models import CoverageGap


def load_json(text: str):
    quoted = escaped = False
    depth = 0
    for char in text:
        if quoted:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                quoted = False
        elif char == '"':
            quoted = True
        elif char in "[{":
            depth += 1
            if depth > 128:
                raise CoverageGap("JSON nesting limit")
        elif char in "]}":
            depth -= 1
    return json.loads(text)


def load_xml(text: str) -> ElementTree.Element:
    if re.search(r"<!\s*(?:DOCTYPE|ENTITY)", text, re.I):
        raise CoverageGap("XML declarations restricted")
    return ElementTree.fromstring(text)
