"""Held by the checker: one test-only container rule, for the retraction vectors r01-r58 (draft-wright-verdict-record-06
Section 7.1: "It steps only to a held version whose container shows that the key that bound it belongs to the
writer").

A container of kind "test-writer-key" is an object with exactly the members kind, record_sha256, writer and key_ref.
It shows the record when record_sha256 is the SHA-256 of the record's exact bytes, writer equals the record's writer,
and the checker's trust anchors list key_ref under that writer (anchors {"writers": {writer: [key_ref, ...]}}).
Otherwise it names the first of these that does not hold.

STOPGAP, labelled: this container carries no signature. It states which key bound the bytes, and the checker's trust
anchors say whose key that is. It stands in for the SCITT Signed Statement that -06 Section 3.1 profiles, so that the
vectors can test the walk's container condition without signing. Retires when the vectors carry SCITT Signed
Statements and the checker holds a rule for them.
"""
import hashlib

SOURCE = {"url": "https://github.com/diggertydog/verdict-record-test-vectors/blob/main/README.md",
          "section": "Test-only containers",
          "stopgap": "unsigned test container; retires when the vectors carry SCITT Signed Statements"}


class TestWriterKey:
    KIND = "test-writer-key"

    @staticmethod
    def shows(record_bytes, writer, c, anchors):
        if set(c) != {"kind", "record_sha256", "writer", "key_ref"}:
            return "the container has other members than kind, record_sha256, writer and key_ref"
        if c["record_sha256"] != hashlib.sha256(record_bytes).hexdigest():
            return "the container names other bytes"
        if c["writer"] != writer:
            return "the container binds the bytes to a party the record does not name in writer"
        if c["key_ref"] not in ((anchors.get("writers") or {}).get(writer) or []):
            return "the trust anchors do not list this key for the writer"
        return None


CONTAINERS = (TestWriterKey,)
