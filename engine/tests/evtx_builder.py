"""Write small .evtx files for the tests, in the binary format that Windows uses."""

import struct
from xml.etree import ElementTree

from engine.ingestion.sysmon_xml import EVENT_NAMESPACE


_CHUNK_SIZE = 0x10000
_TEXT, _WORD, _QWORD, _XML = 0x01, 0x06, 0x0A, 0x21


class _Chunk:
    def __init__(self) -> None:
        self.data = bytearray(0x200)
        self.templates: dict[tuple, int] = {}
        self.records: list[int] = []

    def _name(self, name: str) -> None:
        self.data += struct.pack("<IHH", 0, 0, len(name)) + name.encode("utf-16-le") + b"\0\0"

    def _open(self, name: str, attributes: dict[str, str | int]) -> None:
        self.data += struct.pack("<BHII", 0x41 if attributes else 0x01, 0xFFFF, 0, len(self.data) + 11)
        self._name(name)
        if attributes:
            self.data += bytes(4)
        for key, value in attributes.items():
            self.data += struct.pack("<BI", 0x06, len(self.data) + 5)
            self._name(key)
            self._value(value)
        self.data += b"\x02"

    def _value(self, value: str | int, kind: int = _TEXT) -> None:
        if isinstance(value, int):
            self.data += struct.pack("<BHB", 0x0D, value, kind)
        else:
            self.data += struct.pack("<BBH", 0x05, _TEXT, len(value)) + value.encode("utf-16-le")

    def _element(self, name: str, attributes: dict[str, str | int], value: str | int = "", kind: int = _TEXT) -> None:
        self._open(name, attributes)
        self._value(value, kind)
        self.data += b"\x04"

    def _instance(self, key: tuple, write_template, values: list[tuple[int, bytes]]) -> None:
        """A template is written inside the first event that uses it. Later events point to it."""

        self.data += b"\x0f\x01\x01\x00"
        known = self.templates.get(key)
        self.data += struct.pack("<BBII", 0x0C, 1, 0, known or len(self.data) + 10)
        if known is None:
            start = self.templates[key] = len(self.data)
            self.data += bytes(0x18) + b"\x0f\x01\x01\x00"
            write_template()
            self.data += b"\x00"
            struct.pack_into("<I", self.data, start + 0x14, len(self.data) - start - 0x18)
        self.data += struct.pack("<I", len(values))
        for kind, value in values:
            self.data += struct.pack("<HBB", len(value), kind, 0)
        for _, value in values:
            self.data += value

    def add(self, xml: str) -> None:
        root = ElementTree.fromstring(xml)
        namespace = f"{{{EVENT_NAMESPACE}}}"
        system = root.find(f"{namespace}System")
        fields = [(item.get("Name"), item.text or "") for item in root.iter(f"{namespace}Data")]
        event_id, record_id = (system.find(f"{namespace}{name}").text for name in ("EventID", "EventRecordID"))
        start = len(self.data)
        self.data += b"**\0\0" + bytes(4) + struct.pack("<QQ", int(record_id), 0)

        def outer() -> None:
            self._open("Event", {"xmlns": EVENT_NAMESPACE})
            self._open("System", {})
            self._element("Provider", {"Name": system.find(f"{namespace}Provider").get("Name")})
            self._element("EventID", {}, 0, _WORD)
            self._element("EventRecordID", {}, 1, _QWORD)
            self._element("Channel", {}, "Microsoft-Windows-Sysmon/Operational")
            self._element("Computer", {}, 2)
            self.data += b"\x04"
            self._value(3, _XML)
            self.data += b"\x04"

        def inner() -> None:
            self._open("EventData", {})
            for number, (name, _) in enumerate(fields):
                self._element("Data", {"Name": name}, number)
            self.data += b"\x04"

        # Windows writes the event's own fields as a second template inside the first one.
        text = [(_TEXT, value.encode("utf-16-le")) for _, value in fields]
        key = tuple(name for name, _ in fields)
        values = [
            (_WORD, struct.pack("<H", int(event_id))), (_QWORD, struct.pack("<Q", int(record_id))),
            (_TEXT, (system.findtext(f"{namespace}Computer") or "").encode("utf-16-le")),
        ]
        # The nested part comes last, so its size is known after it is written.
        self._instance(("outer",), outer, [*values, (_XML, b"")])
        size_at = len(self.data) - sum(len(value) for _, value in values) - 4
        begin = len(self.data)
        self._instance(key, inner, text)
        struct.pack_into("<H", self.data, size_at, len(self.data) - begin)

        self.data += bytes(-len(self.data) % 8)
        self.data += struct.pack("<I", len(self.data) - start + 4)
        struct.pack_into("<I", self.data, start + 4, len(self.data) - start)
        self.records.append(int(record_id))

    def finish(self) -> bytes:
        first, last = self.records[0], self.records[-1]
        struct.pack_into("<8sQQQQIII", self.data, 0, b"ElfChnk\0", first, last, first, last, 0x80, 0, len(self.data))
        return bytes(self.data).ljust(_CHUNK_SIZE, b"\0")


def build_evtx(events: list[str], per_chunk: int = 20) -> bytes:
    """Write events given as XML. Each must have a record number."""

    chunks = []
    for start in range(0, len(events), per_chunk):
        chunk = _Chunk()
        for xml in events[start:start + per_chunk]:
            chunk.add(xml)
        chunks.append(chunk.finish())
    header = bytearray(0x1000)
    struct.pack_into("<8sQQQIHHHH", header, 0, b"ElfFile\0", 0, len(chunks) - 1, len(events) + 1, 0x80, 1, 3, 0x1000, len(chunks))
    return bytes(header) + b"".join(chunks)
