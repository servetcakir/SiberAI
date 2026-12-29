"""Read events from a Windows .evtx log file.

python-evtx understands the binary format, but it reads the layout of an event again for every event.
Events of one type share a layout, so this module reads each layout once per chunk.
"""

import re
import struct
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from xml.sax.saxutils import escape

from Evtx import Nodes as nodes
from Evtx.Evtx import ChunkHeader

from engine.ingestion.sysmon_xml import SUPPORTED_EVENT_IDS


_CHUNK_MAGIC = b"ElfChnk\x00"
_RECORD_MAGIC = b"**\x00\x00"
_FILE_HEADER_SIZE = 0x1000
_CHUNK_SIZE = 0x10000
_CHUNK_HEADER_SIZE = 0x200
_RECORD_HEADER_SIZE = 0x18
_CHANGED_WHILE_OPEN = 0x1
# A damaged file can repeat a value inside itself. No real event is this long.
_MAX_XML_LENGTH = 1_000_000
_NOT_XML = re.compile("[^\t\n\r\x20-\ud7ff\ue000-\ufffd\U00010000-\U0010ffff]")


@dataclass(slots=True)
class _Layout:
    # Fixed text, and the numbers of the values that go between.
    parts: list[str | int] = field(default_factory=list)
    event_id: str | int | None = None


class _ReadWhenNeeded(dict):
    """Names or templates by position. The event that first used one may be damaged or skipped."""

    def __init__(self, read: Callable[[int], nodes.BXmlNode]) -> None:
        super().__init__()
        self._read = read

    def __missing__(self, offset: int) -> nodes.BXmlNode:
        return self._read(offset)


class _Chunk(ChunkHeader):
    """One 64 KB part of the file. It does not depend on the other parts."""

    def __init__(self, data: bytes) -> None:
        super().__init__(data, 0)
        # The library follows chains of names and templates, which never end in some damaged files.
        self._strings = _ReadWhenNeeded(self.add_string)
        self._templates = _ReadWhenNeeded(self.add_template)
        self.layouts: dict[int, _Layout] = {}

    def strings(self) -> _ReadWhenNeeded:
        return self._strings

    def templates(self) -> _ReadWhenNeeded:
        return self._templates


def read_evtx_events(data: bytes) -> Iterator[str | None]:
    """Read the XML of each event, newest first.

    An event that cannot be read is an empty string. An event the engine does not use is None.
    """

    for chunk in _chunks(data):
        end = min(max(struct.unpack_from("<I", chunk, 0x30)[0], _CHUNK_HEADER_SIZE), len(chunk))
        reader, found = _Chunk(chunk), []
        offset = _CHUNK_HEADER_SIZE
        while offset + _RECORD_HEADER_SIZE < end:
            size = struct.unpack_from("<I", chunk, offset + 4)[0]
            if chunk[offset:offset + 4] != _RECORD_MAGIC or not _RECORD_HEADER_SIZE < size <= end - offset:
                found.append("")
                offset = chunk.find(_RECORD_MAGIC, offset + 4, end)
                if offset == -1:
                    break
                continue
            try:
                found.append(_event_xml(reader, offset + _RECORD_HEADER_SIZE))
            except Exception:  # The library raises many kinds of errors for damaged data.
                found.append("")
            offset += size
        yield from reversed(found)


def _chunks(data: bytes) -> list[bytes]:
    if len(data) <= _FILE_HEADER_SIZE:
        return []
    count = struct.unpack_from("<H", data, 0x2A)[0]
    flags = struct.unpack_from("<I", data, 0x78)[0]
    found = [data[start:start + _CHUNK_SIZE] for start in range(_FILE_HEADER_SIZE, len(data), _CHUNK_SIZE)]
    # Parts after the count are left from before the log was cleared, unless Windows was still writing the file.
    if not flags & _CHANGED_WHILE_OPEN:
        found = found[:count]
    found = [chunk for chunk in found if chunk.startswith(_CHUNK_MAGIC) and len(chunk) > _CHUNK_HEADER_SIZE]
    # Windows starts again at the top of a full log, so the last part of the file is not always the newest.
    return sorted(found, key=lambda chunk: struct.unpack_from("<Q", chunk, 0x18)[0], reverse=True)


def _event_xml(chunk: _Chunk, offset: int) -> str | None:
    root = nodes.RootNode(chunk._buf, offset, chunk, None)
    layout, values = _layout(chunk, root), root.substitutions()
    event_id = layout.event_id
    if isinstance(event_id, int):
        event_id = values[event_id].string()
    if event_id is not None and event_id not in SUPPORTED_EVENT_IDS:
        return None
    return _render(chunk, layout, values)


def _render(chunk: _Chunk, layout: _Layout, values: list) -> str:
    texts: dict[int, str] = {}
    result, length = [], 0
    for part in layout.parts:
        if isinstance(part, int):
            if part not in texts:
                value = values[part]
                if isinstance(value, nodes.BXmlTypeNode):
                    inner = value.root()
                    texts[part] = _render(chunk, _layout(chunk, inner), inner.substitutions())
                else:
                    texts[part] = _text(value.string())
            part = texts[part]
        length += len(part)
        if length > _MAX_XML_LENGTH:
            raise ValueError("The event is too long")
        result.append(part)
    return "".join(result)


def _text(value: str) -> str:
    return escape(_NOT_XML.sub("", value), {'"': "&quot;"})


def _layout(chunk: _Chunk, root: nodes.RootNode) -> _Layout:
    offset = root.template_instance().template_offset()
    if offset not in chunk.layouts:
        layout = _Layout()
        for node in root.template().children():
            _add(node, layout)
        chunk.layouts[offset] = layout
    return chunk.layouts[offset]


def _add(node: nodes.BXmlNode, layout: _Layout) -> None:
    parts = layout.parts
    if isinstance(node, nodes.OpenStartElementNode):
        name = node.tag_name()
        parts.append(f"<{name}")
        content = []
        for child in node.children():
            if isinstance(child, nodes.AttributeNode):
                parts.append(f' {child.attribute_name().string()}="')
                _add(child.attribute_value(), layout)
                parts.append('"')
            else:
                content.append(child)
        parts.append(">")
        start = len(parts)
        for child in content:
            _add(child, layout)
        if name == "EventID" and len(parts) == start + 1:
            layout.event_id = parts[start]
        parts.append(f"</{name}>")
    elif isinstance(node, (nodes.NormalSubstitutionNode, nodes.ConditionalSubstitutionNode)):
        parts.append(node.index())
    elif isinstance(node, nodes.ValueNode):
        parts.append(_text(node.children()[0].string()))
    elif isinstance(node, nodes.CDataSectionNode):
        parts.append(_text(node.cdata()))
    elif isinstance(node, nodes.EntityReferenceNode):
        parts.append(node.entity_reference())
