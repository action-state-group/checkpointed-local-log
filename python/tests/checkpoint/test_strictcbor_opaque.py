# SPDX-License-Identifier: Apache-2.0
"""A claim the reader does not know is opaque: any tag and simple value is
accepted in its value, nothing else is relaxed."""
from __future__ import annotations

import pytest

from cll import cbor
from cll.checkpoint import wire02
from cll.checkpoint.strictcbor import check_strict, claim_entries

KNOWN = frozenset({"kind", "cadence"})


def _claims(name: str, value_hex: str) -> bytes:
    """A claims map holding the known claim ``cadence`` and one more entry."""
    first, second = ("cadence", "00"), (name, value_hex)
    entries = sorted([first, second], key=lambda e: bytes([0x60 | len(e[0])]) + e[0].encode())
    return bytes([0xA0 | len(entries)]) + b"".join(
        bytes([0x60 | len(n)]) + n.encode() + bytes.fromhex(v) for n, v in entries
    )


ACCEPTED = [
    "c100",  # a tag
    "d9ffff00",  # a tag number no registry assigns
    "c1c100",  # a tag in a tag
    "81c100",  # a tag in an array
    "a1616181c100",  # a tag in a map
    "c1f7",  # a tag holding undefined
    "f7",  # undefined
    "f0",  # an unassigned simple value
    "e0",  # simple value 0..19
    "f820",  # an extended simple value
    "f8ff",
    "c1" * 15 + "00",  # 15 tags still fit the 16 levels
]
REFUSED = [
    "c1",  # a tag with no content
    "d80100",  # a tag number not in its shortest form
    "c11801",  # a tag holding an integer not in its shortest form
    "c1a2616100616101",  # a tag holding a repeated map key
    "c1a1f500",  # a tag holding a boolean map key
    "a1c10000",  # a tag as a map key
    "c19fff",  # a tag holding an indefinite-length array
    "c161ff",  # a tag holding invalid UTF-8
    "c1fb3ff8000000000000",  # a tag holding a float that fits fewer bytes
    "f81f",  # an extended simple value below 32
    "c1" * 16 + "00",  # one level too deep
]


@pytest.mark.parametrize("value", ACCEPTED)
def test_an_unknown_claim_takes_any_tag_and_simple_value(value):
    entries = claim_entries(_claims("zz", value), known=KNOWN)
    assert entries["zz"] == bytes.fromhex(value)


@pytest.mark.parametrize("value", REFUSED)
def test_an_unknown_claim_keeps_every_other_rule(value):
    with pytest.raises(ValueError):
        claim_entries(_claims("zz", value), known=KNOWN)


def test_a_tag_content_out_of_order_is_an_order_failure_only():
    value = "d903e8a220001818" + "00"
    data = _claims("zz", value)
    with pytest.raises(ValueError):
        claim_entries(data, known=KNOWN)
    assert claim_entries(data, ordered=False, known=KNOWN)["zz"] == bytes.fromhex(value)


@pytest.mark.parametrize("value", ["c100", "f7", "f0", "f820"])
def test_a_known_claim_and_any_other_reading_take_no_tag_or_simple_value(value):
    with pytest.raises(ValueError):
        claim_entries(_claims("kind", value), known=KNOWN)
    with pytest.raises(ValueError):
        claim_entries(_claims("zz", value))  # no known set: nothing is opaque
    with pytest.raises(ValueError):
        check_strict(bytes.fromhex(value), ordered=True)


@pytest.mark.parametrize("value", ACCEPTED)
def test_the_wire02_reader_takes_the_same_values(value):
    data = _claims("zz", value)
    wire02._decode(data, known=wire02._CLAIMS_READ)


# The -04 form reads floats in any width, so only that case differs.
@pytest.mark.parametrize("value", [v for v in REFUSED if v != "c1fb3ff8000000000000"])
def test_the_wire02_reader_refuses_the_same_values(value):
    with pytest.raises(wire02.Wire02Error):
        wire02._decode(_claims("zz", value), known=wire02._CLAIMS_READ)


@pytest.mark.parametrize("value", ["c100", "f7", "f820"])
def test_the_wire02_reader_refuses_them_in_a_claim_it_reads(value):
    with pytest.raises(wire02.Wire02Error):
        wire02._decode(_claims("log_size", value), known=wire02._CLAIMS_READ)
    with pytest.raises(wire02.Wire02Error):
        wire02._decode(_claims("cadence", value), known=wire02._CLAIMS_READ)


def test_a_tag_is_not_acted_on_when_the_wire02_reader_decodes_it():
    # Tag 28 (value sharing) and tag 0 holding a number would act on their content.
    for value in ("d81c00", "c000", "d81d00"):
        decoded = wire02._decode(_claims("zz", value), known=wire02._CLAIMS_READ)
        assert decoded["zz"] == 0
    assert cbor.check_structure(_claims("zz", "c100"), known=wire02._CLAIMS_READ) != []
