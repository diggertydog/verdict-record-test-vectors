"""Writes drafts/draft-wright-verdict-record-03.xml: the -03 XML as posted, fetched from the IETF archive.

    python3 drafts/fetch_03.py

It writes the file only if its size and SHA-256 are those pinned below, the bytes posted on 25 Nov 2026. The
repository also keeps a copy; this script lets a reader confirm that copy against the IETF archive.
"""
import hashlib
import os
import sys
import urllib.request

URL = "https://www.ietf.org/archive/id/draft-wright-verdict-record-03.xml"
SIZE = 141280
SHA256 = "2aa0b13e19fe411828362bbbac4953706f4808e4bedf84944fc22cca2a25d0c2"
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "draft-wright-verdict-record-03.xml")

b = urllib.request.urlopen(URL, timeout=60).read()
if len(b) != SIZE or hashlib.sha256(b).hexdigest() != SHA256:
    sys.exit("not the -03 XML as posted: %d bytes, sha256 %s; nothing written" % (len(b), hashlib.sha256(b).hexdigest()))
open(OUT, "wb").write(b)
print("wrote %s (%d bytes, sha256 %s)" % (OUT, SIZE, SHA256))
