# WorldShepherd numeric boundary contribution (proposed)

Target: draft-wright-verdict-record-05, Section 4.3; upstream bfc9ffef482536815467b2c73e29672f30704878. Extends g49/g50 with eight integer pairs near positive and negative 2^53, exact integer versus IEEE 754 binary64 interpretations, and correct versus incorrect declared rule results. Synthetic data only. No independent full checker, container validation, or new defect is claimed.

Run `python3 generate.py /path/to/pinned/upstream` from any directory. The generator requires Python 3 and the pinned reference checkout. Expected answers are computed independently of the reference checker; actual report fields and report duties are tested separately. Case files retain Appendix A-style bytes, evidence, digests, policy and bounds. Proposed open answers are in expected.json; no upstream answer commitment was copied or invented. Maintainer may assign final case IDs and seal answers using repository conventions. Existing upstream files are untouched. `sha256sum -c SHA256SUMS` verifies the submitted package before running the generator.


Original upstream template license retained in LICENSE.
