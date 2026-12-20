"""The claim structure the C2PA Conformance Program assessed Oprindo against.

These assertions read the SIGNED CLAIM BYTES out of the produced asset, because
the SDK's own JSON view merges created and gathered assertions and so cannot see
either of the first two properties at all:

  1. every assertion in ``created_assertions``, none left in ``gathered``
  2. the actions assertion FIRST in ``created_assertions``
  3. the inception action reflects origin (created de novo vs opened)

Signing is done locally with a development key rather than by calling the
service, so the suite is offline but the signature is REAL — which matters,
because the claim is permuted inside the bytes being signed and the whole
design rests on the signature still validating afterwards.

Skipped entirely unless the ``c2pa`` extra and ``cryptography`` are installed;
both are heavy native wheels and the SDK's core is stdlib-only.
"""

from __future__ import annotations

import base64
import io
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

try:
    import c2pa  # type: ignore
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric import utils as asym_utils

    _DEPS = True
except ImportError:  # pragma: no cover - exercised by the stdlib-only CI job
    _DEPS = False

from oprindo._cbor import array_element_spans, map_value_spans, read_text_string  # noqa: E402
from oprindo._manifest_store import (  # noqa: E402
    manifest_store_fragments,
    read_manifest_store,
)
from oprindo.client import Oprindo, OprindoError, _claim_generator  # noqa: E402

FIXTURES = Path(__file__).parent / "fixtures"

TINY_JPEG = base64.b64decode(
    "/9j/4AAQSkZJRgABAQEAYABgAAD/2wBDAAgGBgcGBQgHBwcJCQgKDBQNDAsLDBkSEw8UHRofHh0a"
    "HBwgJC4nICIsIxwcKDcpLDAxNDQ0Hyc5PTgyPC4zNDL/wAALCAABAAEBAREA/8QAFAABAAAAAAAA"
    "AAAAAAAAAAAACf/EABQQAQAAAAAAAAAAAAAAAAAAAAD/2gAIAQEAAD8AKp//2Q=="
)


# Synthetic, single-colour images from the worker interoperability suite.
TINY_WEBP = base64.b64decode(
    "UklGRjYAAABXRUJQVlA4ICoAAABwAQCdASoHAAUAAgA0JaACdAFAAAD++sQ//0JP/+Js//pNnwiowmkjsAA="
)

LOSSLESS_WEBP = base64.b64decode(
    "UklGRhwAAABXRUJQVlA4TA8AAAAvBgABAAcQUcD+ByKi/wEA"
)

ALPHA_WEBP = base64.b64decode(
    "UklGRlYAAABXRUJQVlA4WAoAAAAQAAAABgAABAAAQUxQSAoAAAABB1DAiAhERP8DVlA4ICYAAACQAQCdASoH"
    "AAUAAgA0JYgCdLoAA5gA/vd+L8UApHDnfm+x7McAAA=="
)

TINY_AVIF = base64.b64decode(
    "AAAAHGZ0eXBhdmlmAAAAAG1pZjFhdmlmbWlhZgAAANZtZXRhAAAAAAAAACFoZGxyAAAAAAAAAABwaWN0AAAA"
    "AAAAAAAAAAAAAAAAACJpbG9jAAAAAERAAAEAAQAAAAAA+gABAAAAAAAAACsAAAAjaWluZgAAAAAAAQAAABVp"
    "bmZlAgAAAAABAABhdjAxAAAAAA5waXRtAAAAAAABAAAAVmlwcnAAAAA4aXBjbwAAAAxhdjFDgUBsAAAAABRp"
    "c3BlAAAAAAAAAEAAAAAgAAAAEHBpeGkAAAAAAwwMDAAAABZpcG1hAAAAAAAAAAEAAQOBAgMAAAAzbWRhdBIA"
    "CglYFT/7WgIaDcIyHBlHh4YhiaaaZoAVANyrqX8UDYQ3/77XN0BxZYA="
)

ALPHA_AVIF = base64.b64decode(
    "AAAAHGZ0eXBhdmlmAAAAAG1pZjFhdmlmbWlhZgAAAXBtZXRhAAAAAAAAACFoZGxyAAAAAAAAAABwaWN0AAAA"
    "AAAAAAAAAAAAAAAAADRpbG9jAAAAAERAAAIAAQAAAAABlAABAAAAAAAAACUAAgAAAAABuQABAAAAAAAAABUA"
    "AAA4aWluZgAAAAAAAgAAABVpbmZlAgAAAAABAABhdjAxAAAAABVpbmZlAgAAAAACAABhdjAxAAAAAA5waXRt"
    "AAAAAAABAAAAr2lwcnAAAACKaXBjbwAAAAxhdjFDgUBsAAAAABRpc3BlAAAAAAAAABgAAAASAAAAEHBpeGkA"
    "AAAAAwwMDAAAAAxhdjFDgUB8AAAAAA5waXhpAAAAAAEMAAAAOGF1eEMAAAAAdXJuOm1wZWc6bXBlZ0I6Y2lj"
    "cDpzeXN0ZW1zOmF1eGlsaWFyeTphbHBoYQAAAAAdaXBtYQAAAAAAAAACAAEDgQIDAAIEhAIFhgAAABppcmVm"
    "AAAAAAAAAA5hdXhsAAIAAQABAAAAQm1kYXQSAAoJWBEvFrQENBuEMhYZR4eGIYmmmmaAAACLO5tag6GAIZvA"
    "EgAKBlgRLxY6gDIJGAA44QAJDSxM"
)

FFMPEG_AVIF = base64.b64decode(
    "AAAAIGZ0eXBhdmlmAAAAAGF2aWZtaWYxbWlhZk1BMUIAAAD5bWV0YQAAAAAAAAAvaGRscgAAAAAAAAAAcGlj"
    "dAAAAAAAAAAAAAAAAFBpY3R1cmVIYW5kbGVyAAAAAA5waXRtAAAAAAABAAAAHmlsb2MAAAAARAAAAQABAAAA"
    "AQAAASEAAAAiAAAAKGlpbmYAAAAAAAEAAAAaaW5mZQIAAAAAAQAAYXYwMUNvbG9yAAAAAGppcHJwAAAAS2lw"
    "Y28AAAAUaXNwZQAAAAAAAAAwAAAAIAAAABBwaXhpAAAAAAMICAgAAAAMYXYxQ4EADAAAAAATY29scm5jbHgA"
    "AgACAAIAAAAAF2lwbWEAAAAAAAAAAQABBAECgwQAAAAqbWRhdAoKAAAAAqX/Nr5gEDIUEADAAAACgAAACzz8"
    "u0QBL7ZmtKA="
)

STILLS = [
    (TINY_WEBP, "image/webp"), (LOSSLESS_WEBP, "image/webp"), (ALPHA_WEBP, "image/webp"),
    (TINY_AVIF, "image/avif"), (FFMPEG_AVIF, "image/avif"), (ALPHA_AVIF, "image/avif"),
]


def _tiny_png() -> bytes:
    """A 1x1 PNG, built rather than embedded so the CRCs are provably right."""
    import struct
    import zlib

    def chunk(kind: bytes, data: bytes) -> bytes:
        return (
            struct.pack(">I", len(data))
            + kind
            + data
            + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF)
        )

    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0))
        + chunk(b"IDAT", zlib.compress(b"\x00\xff\x00\x00"))
        + chunk(b"IEND", b"")
    )


def _active_claim(asset: bytes, mime: str) -> bytes:
    """The claim: the last CBOR box in the store carrying created_assertions."""
    store = read_manifest_store(asset, manifest_store_fragments(asset, mime))
    for i in range(len(store) - 8, 3, -1):
        if store[i : i + 4] != b"cbor":
            continue
        n = int.from_bytes(store[i - 4 : i], "big")
        if n < 8 or i - 4 + n > len(store):
            continue
        candidate = store[i + 4 : i - 4 + n]
        try:
            if "created_assertions" in map_value_spans(candidate, 0):
                return candidate
        except ValueError:
            pass
    raise AssertionError("no claim with created_assertions found in the store")


def _labels(claim: bytes, field: str) -> list[str]:
    """Assertion labels referenced by a named claim field, in claim order."""
    span = map_value_spans(claim, 0).get(field)
    if span is None:
        return []
    out = []
    for element in array_element_spans(claim, span.start).elements:
        url = map_value_spans(claim, element.start).get("url")
        text = read_text_string(claim, url.start) if url else None
        _, _, tail = (text or "").partition("c2pa.assertions/")
        out.append(tail)
    return out


def _ephemeral_chain():
    """A throwaway root + leaf chain c2pa-rs accepts, minted per run with openssl.

    No key material is committed to this repository. The recipe mirrors the
    Oprindo development chain exactly, because c2pa-rs enforces a certificate
    profile and reproducing it by hand is a source of false test failures
    rather than a thing under test. Set key identifiers explicitly because
    OpenSSL versions differ in which identifiers they add automatically.
    """
    import subprocess
    import tempfile

    tmp = tempfile.TemporaryDirectory(prefix="oprindo-test-certs-")
    d = Path(tmp.name)

    def run(*args: str, **kwargs) -> None:
        subprocess.run(["openssl", *args], check=True, capture_output=True, **kwargs)

    run("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(d / "root.key.pem"))
    run(
        "req", "-new", "-x509", "-key", str(d / "root.key.pem"), "-sha256", "-days", "365",
        "-subj", "/O=Oprindo Test/CN=Oprindo Test Root", "-out", str(d / "root.cert.pem"),
    )
    run("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(d / "leaf.sec1.pem"))
    # PKCS#8: the c2pa bindings reject SEC1 "EC PRIVATE KEY" PEMs.
    run("pkcs8", "-topk8", "-nocrypt", "-in", str(d / "leaf.sec1.pem"), "-out", str(d / "leaf.key.pem"))
    run(
        "req", "-new", "-key", str(d / "leaf.key.pem"), "-sha256",
        "-subj", "/O=Oprindo Test/CN=Oprindo Test Signer", "-out", str(d / "leaf.csr.pem"),
    )
    (d / "ext.cnf").write_text(
        "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always\n"
        "keyUsage=digitalSignature\nextendedKeyUsage=emailProtection\n"
    )
    run(
        "x509", "-req", "-in", str(d / "leaf.csr.pem"), "-CA", str(d / "root.cert.pem"),
        "-CAkey", str(d / "root.key.pem"), "-CAcreateserial", "-sha256", "-days", "180",
        "-extfile", str(d / "ext.cnf"), "-out", str(d / "leaf.cert.pem"),
    )

    pem = (d / "leaf.cert.pem").read_text() + (d / "root.cert.pem").read_text()
    key = serialization.load_pem_private_key((d / "leaf.key.pem").read_bytes(), password=None)
    tmp.cleanup()
    return pem, key


class _LocallySigning(Oprindo):
    """Signs with a development key instead of calling the service.

    Emulates broker-owned COSE with a real signature over the supplied claim.
    The SDK must embed the complete response and validate the resulting asset.
    """

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._chain, self._key = _ephemeral_chain()

    def _json(self, method, path, payload=None, auth=True):
        if path == "/v1/signing-info":
            return 200, {"cert_chain": [self._chain], "trust_state": "pre_conformance"}
        if path == "/v1/sign-claim":
            # Emulate the broker's complete COSE response, signing the actual
            # supplied claim with a real ephemeral key. No raw-digest fallback.
            claim = base64.b64decode(payload["claim_bytes_b64"], validate=True)
            chain = [cert.public_bytes(serialization.Encoding.DER)
                     for cert in x509.load_pem_x509_certificates(self._chain.encode())]
            protected = _cbor({1: -7, 33: chain})
            der = self._key.sign(_cbor(["Signature1", protected, b"", claim]), ec.ECDSA(hashes.SHA256()))
            r, s = asym_utils.decode_dss_signature(der)
            raw = r.to_bytes(32, "big") + s.to_bytes(32, "big")
            reserve = payload["reserve_size"]
            pad = reserve - len(protected) - 100
            for _ in range(8):
                cose = b"\xd2" + _cbor([protected, {"pad": bytes(pad)}, None, raw])
                if len(cose) == reserve:
                    break
                pad += reserve - len(cose)
            assert len(cose) == reserve
            self.last_payload = payload
            self.last_cose = cose
            return 200, {
                "cose_sign1": base64.b64encode(cose).decode(),
                "trust_state": "pre_conformance",
                "timestamp_included": False,
                "evidence_id": "00000000-0000-4000-8000-000000000000",
            }
        raise AssertionError(f"unexpected request to {path}")


def _cbor(value):
    """Small test-only COSE encoder; production takes broker bytes unchanged."""
    def head(major, number):
        if number < 24:
            return bytes([(major << 5) | number])
        width = 1 if number < 256 else 2 if number < 65536 else 4
        return bytes([(major << 5) | {1: 24, 2: 25, 4: 26}[width]]) + number.to_bytes(width, "big")
    if value is None:
        return b"\xf6"
    if isinstance(value, int):
        return head(0, value) if value >= 0 else head(1, -1 - value)
    if isinstance(value, bytes):
        return head(2, len(value)) + value
    if isinstance(value, str):
        data = value.encode()
        return head(3, len(data)) + data
    if isinstance(value, list):
        return head(4, len(value)) + b"".join(_cbor(item) for item in value)
    if isinstance(value, dict):
        return head(5, len(value)) + b"".join(_cbor(key) + _cbor(item) for key, item in value.items())
    raise TypeError(value)


GENERATOR = {"name": "Test Generator", "version": "1.0.0"}


@unittest.skipUnless(_DEPS, "requires the c2pa extra and cryptography")
class ClaimConformance(unittest.TestCase):
    def setUp(self):
        self.sdk = _LocallySigning("opr_live_test", base_url="https://api.invalid")

    def _mark(self, data: bytes) -> bytes:
        return self.sdk.mark(data, "image/jpeg", GENERATOR).asset

    def test_embeds_the_complete_broker_cose_without_rewrapping(self):
        for asset, mime in [(TINY_JPEG, "image/jpeg"), (_tiny_png(), "image/png")]:
            with self.subTest(mime=mime):
                signed = self.sdk.mark(asset, mime, GENERATOR).asset
                store = read_manifest_store(signed, manifest_store_fragments(signed, mime))
                self.assertIn(self.sdk.last_cose, store)
                self.assertEqual(base64.b64decode(self.sdk.last_payload["claim_bytes_b64"]), _active_claim(signed, mime))
                self.assertGreater(self.sdk.last_payload["reserve_size"], 10000)

    def test_refuses_an_obsolete_raw_signature_response(self):
        original = self.sdk._json
        def obsolete(method, path, payload=None, auth=True):
            if path == "/v1/sign-claim":
                return 200, {"signature": "AA==", "trust_state": "trusted"}
            return original(method, path, payload, auth)
        self.sdk._json = obsolete
        with self.assertRaises(OprindoError) as caught:
            self._mark(TINY_JPEG)
        self.assertEqual(caught.exception.code, "signing_failed")

    def test_refuses_trusted_label_without_a_timestamp(self):
        original = self.sdk._json
        def mislabeled(method, path, payload=None, auth=True):
            status, result = original(method, path, payload, auth)
            if path == "/v1/sign-claim":
                result["trust_state"] = "trusted"
            return status, result
        self.sdk._json = mislabeled
        with self.assertRaises(OprindoError) as caught:
            self._mark(TINY_JPEG)
        self.assertEqual(caught.exception.code, "signing_failed")

    def test_every_assertion_is_created_and_gathered_is_empty(self):
        claim = _active_claim(self._mark(TINY_JPEG), "image/jpeg")
        self.assertEqual(_labels(claim, "gathered_assertions"), [])
        self.assertIn("c2pa.hash.data", _labels(claim, "created_assertions"))

    def test_actions_assertion_is_first(self):
        claim = _active_claim(self._mark(TINY_JPEG), "image/jpeg")
        self.assertRegex(_labels(claim, "created_assertions")[0], r"^c2pa\.actions(\.v\d+)?$")

    def test_png_survives_the_store_rewrite(self):
        """PNG takes a different path: the rewritten chunks need fresh CRCs.

        A wrong CRC would not show up as a claim problem, so this asserts the
        signature validates rather than merely that the labels look right.
        """
        signed = self.sdk.mark(_tiny_png(), "image/png", GENERATOR).asset
        claim = _active_claim(signed, "image/png")
        self.assertRegex(_labels(claim, "created_assertions")[0], r"^c2pa\.actions(\.v\d+)?$")
        with c2pa.Reader("image/png", io.BytesIO(signed)) as reader:
            report = json.loads(reader.json())
        results = report.get("validation_results", {}).get("activeManifest", {})
        self.assertIn(
            "claimSignature.validated", {e.get("code") for e in results.get("success", [])}
        )

    def test_signature_still_validates_over_the_permuted_claim(self):
        """The property the whole design rests on.

        The claim is permuted inside the bytes handed to the signer, so the
        signature covers the permuted claim; the store is then rewritten to
        match. If either half were wrong this would fail.
        """
        signed = self._mark(TINY_JPEG)
        with c2pa.Reader("image/jpeg", io.BytesIO(signed)) as reader:
            report = json.loads(reader.json())
        results = report.get("validation_results", {}).get("activeManifest", {})
        codes = {entry.get("code") for entry in results.get("success", [])}
        self.assertIn("claimSignature.validated", codes)
        self.assertIn("assertion.hashedURI.match", codes)
        self.assertIn("assertion.dataHash.match", codes)
        # The development chain is not trust-listed; nothing else may fail.
        self.assertEqual(
            [f.get("code") for f in results.get("failure", [])],
            ["signingCredential.untrusted"],
        )


@unittest.skipUnless(_DEPS, "requires the c2pa extra and cryptography")
class InceptionAction(unittest.TestCase):
    def setUp(self):
        self.sdk = _LocallySigning("opr_live_test", base_url="https://api.invalid")

    def test_created_de_novo_takes_no_ingredient(self):
        claim = _active_claim(self.sdk.mark(TINY_JPEG, "image/jpeg", GENERATOR).asset, "image/jpeg")
        created = _labels(claim, "created_assertions")
        self.assertFalse([label for label in created if label.startswith("c2pa.ingredient")])

    def test_opens_rather_than_creates_an_asset_with_provenance(self):
        """The case the conformance assessor challenged."""
        source = (FIXTURES / "signed-by-another-product.jpg").read_bytes()
        signed = self.sdk.mark(source, "image/jpeg", GENERATOR).asset
        claim = _active_claim(signed, "image/jpeg")
        created = _labels(claim, "created_assertions")

        # Actions still first, though an ingredient now precedes it in the
        # order c2pa-rs assembles.
        self.assertRegex(created[0], r"^c2pa\.actions(\.v\d+)?$")
        self.assertTrue([label for label in created if label.startswith("c2pa.ingredient")])
        self.assertEqual(_labels(claim, "gathered_assertions"), [])

        with c2pa.Reader("image/jpeg", io.BytesIO(signed)) as reader:
            report = json.loads(reader.json())
        active = report["manifests"][report["active_manifest"]]
        actions = next(
            a for a in active["assertions"] if a["label"].startswith("c2pa.actions")
        )["data"]["actions"]
        self.assertEqual(actions[0]["action"], "c2pa.opened")
        # The origin of ingested content is the parent's to state, not ours.
        self.assertNotIn("digitalSourceType", actions[0])
        # An unlinked c2pa.opened reads Invalid, so the link must be present.
        self.assertTrue(actions[0]["parameters"]["ingredients"])

    def test_refuses_created_over_an_asset_that_carries_provenance(self):
        source = (FIXTURES / "signed-by-another-product.jpg").read_bytes()
        with self.assertRaises(OprindoError) as caught:
            self.sdk.mark(
                source,
                "image/jpeg",
                GENERATOR,
                actions=[{"action": "c2pa.created", "digitalSourceType": "http://example/x"}],
            )
        self.assertEqual(caught.exception.code, "action_not_permitted")

    def test_refuses_opened_with_nothing_to_open(self):
        with self.assertRaises(OprindoError) as caught:
            self.sdk.mark(TINY_JPEG, "image/jpeg", GENERATOR, actions=[{"action": "c2pa.opened"}])
        self.assertEqual(caught.exception.code, "action_not_permitted")

    def test_refuses_a_source_type_on_opened(self):
        source = (FIXTURES / "signed-by-another-product.jpg").read_bytes()
        with self.assertRaises(OprindoError) as caught:
            self.sdk.mark(
                source,
                "image/jpeg",
                GENERATOR,
                actions=[{"action": "c2pa.opened", "digitalSourceType": "http://example/x"}],
            )
        self.assertEqual(caught.exception.code, "action_not_permitted")


class CborSpans(unittest.TestCase):
    """Pure unit tests — no native wheel needed."""

    def test_walks_a_nested_definite_length_map(self):
        # {"a": [1, 2], "b": "xy"}
        encoded = bytes.fromhex("a2616182010261626278790000")[:11]
        spans = map_value_spans(encoded, 0)
        self.assertEqual(set(spans), {"a", "b"})
        self.assertEqual(len(array_element_spans(encoded, spans["a"].start).elements), 2)

    def test_refuses_indefinite_length_items(self):
        from oprindo._cbor import CborError, read_head

        with self.assertRaises(CborError):
            read_head(bytes([0x5F]), 0)  # indefinite-length byte string


class StillImageGuards(unittest.TestCase):
    def test_legacy_and_v2_generator_info(self):
        self.assertEqual(_claim_generator({"claim_generator": "Original/1"}), "Original/1")
        self.assertEqual(_claim_generator({"claim_generator_info": [
            {"name": "App", "version": "2"}, {}, None, {"name": "SDK"}
        ]}), "App/2 SDK")
        self.assertIsNone(_claim_generator({"claim_generator_info": None}))

    def setUp(self):
        self.sdk = Oprindo("opr_test_offline", base_url="https://api.invalid")
        self.sdk._request = lambda *a, **kw: self.fail("unexpected network request")

    def test_opt_out_also_disables_hosted_fallback(self):
        self.sdk.extended_formats = False
        for asset, mime in STILLS:
            with self.assertRaises(OprindoError) as caught:
                self.sdk.mark(asset, mime, GENERATOR, allow_full_service=True)
            self.assertEqual(caught.exception.code, "unsupported_format")
            status = self.sdk.verify(asset, mime)["validation_status"]
            self.assertEqual(status[0]["code"], "oprindo.unsupportedFormat")

    def test_hosted_fallback_preserves_the_explicit_upload_choice_and_mime(self):
        from unittest.mock import Mock, patch

        with patch.dict(sys.modules, {"c2pa": None}):
            for asset, mime in STILLS:
                request = Mock(return_value=(200, asset, {}))
                self.sdk._request = request
                with self.assertRaises(OprindoError) as caught:
                    self.sdk.mark(asset, mime, GENERATOR)
                self.assertEqual(caught.exception.code, "content_local_unavailable")
                request.assert_not_called()
                result = self.sdk.mark(asset, mime, GENERATOR, allow_full_service=True)
                self.assertEqual(result.mime_type, mime)
                self.assertEqual(request.call_args.args[3]["x-oprindo-mime"], mime)
                request.return_value = (200, b'{"manifest_present":false}', {})
                self.assertFalse(self.sdk.verify(asset, mime)["manifest_present"])
                self.assertEqual(request.call_args.args[3]["x-oprindo-mime"], mime)

    def test_rejects_bad_stills_before_any_request(self):
        def change(b, at, value):
            return b[:at] + value + b[at + len(value):]

        for b, mime in [
            (TINY_WEBP, "image/avif"), (TINY_AVIF, "image/webp"),
            (TINY_WEBP, "image/jpeg"), (TINY_AVIF, "image/png"),
            (change(ALPHA_WEBP, 20, b"\x12"), "image/webp"),  # animation
            (change(ALPHA_WEBP, 38, b"\x00"), "image/webp"),  # truncated raw alpha
            (change(TINY_WEBP, 26, (12001).to_bytes(2, "little")), "image/webp"),
            (change(TINY_AVIF, 8, b"avis"), "image/avif"),
            (change(TINY_AVIF, TINY_AVIF.index(b"ispe") + 8, bytes(4)), "image/avif"),
            (change(TINY_AVIF, TINY_AVIF.index(b"mdat") + 10, b"\x00"), "image/avif"),
            (TINY_AVIF + b"\x00\x00\x00\x08moov", "image/avif"),
        ]:
            with self.subTest(mime=mime), self.assertRaises(OprindoError) as caught:
                self.sdk.mark(b, mime, GENERATOR, allow_full_service=True)
            self.assertEqual(caught.exception.code, "asset_unreadable")
            self.assertEqual(self.sdk.verify(b, mime)["validation_status"][0]["code"],
                             "oprindo.assetUnreadable")

    def test_truncated_prefixes_never_reach_native_parsing(self):
        for asset, mime in STILLS:
            for n in range(len(asset)):
                with self.assertRaises(OprindoError):
                    self.sdk._check_format(asset[:n], mime)


@unittest.skipUnless(_DEPS, "requires the c2pa extra and cryptography")
class StillImageConformance(unittest.TestCase):
    def setUp(self):
        self.sdk = _LocallySigning("opr_live_test", base_url="https://api.invalid")

    def test_separate_parents_link_to_their_own_opened_actions(self):
        ids = set()
        for source, mime in [(TINY_JPEG, "image/jpeg"), (_tiny_png(), "image/png"), *STILLS]:
            with self.subTest(mime=mime):
                parent = self.sdk.mark(source, mime, GENERATOR)
                child = self.sdk.mark(parent.asset, mime, GENERATOR, actions=[
                    {"action": "c2pa.opened", "softwareAgent": GENERATOR["name"]},
                ])
                with c2pa.Reader(mime, io.BytesIO(child.asset)) as reader:
                    report = json.loads(reader.json())
                active = report["manifests"][report["active_manifest"]]
                self.assertEqual(self.sdk.last_payload["claim"]["instance_id"], active["instance_id"])
                identifier = active["ingredients"][0]["instance_id"]
                self.assertTrue(identifier)
                self.assertNotIn(identifier, ids)
                ids.add(identifier)
                data = next(a["data"] for a in active["assertions"] if a["label"].startswith("c2pa.actions"))
                self.assertIs(data["allActionsIncluded"], False)
                self.assertEqual(data["actions"][0]["softwareAgent"]["name"], GENERATOR["name"])
                self.assertEqual(len(data["actions"][0]["parameters"]["ingredients"]), 1)

    def test_local_verify_preserves_sandbox_generator(self):
        self.sdk.api_key = "opr_test_local"
        for source, mime in [(TINY_JPEG, "image/jpeg"), (_tiny_png(), "image/png"), *STILLS]:
            with self.subTest(mime=mime):
                signed = self.sdk.mark(source, mime, GENERATOR).asset
                report = self.sdk.verify(signed, mime, allow_hosted=False)
                self.assertIn("Test Generator (oprindo-sandbox)/1.0.0", report["claim_generator"])

    def test_refuses_oversized_staged_asset_before_signing(self):
        from unittest.mock import patch

        with patch("oprindo.client.MAX_STILL_BYTES", 1024):
            for source, mime in STILLS:
                with self.subTest(mime=mime), self.assertRaises(OprindoError) as caught:
                    self.sdk.mark(source, mime, GENERATOR)
                self.assertEqual(caught.exception.code, "payload_too_large")
                self.assertFalse(hasattr(self.sdk, "last_payload"))

    def test_unreadable_cose_is_a_signing_failure(self):
        original = self.sdk._json

        def corrupt(method, path, payload=None, auth=True):
            status, data = original(method, path, payload, auth)
            if path == "/v1/sign-claim":
                data["cose_sign1"] = base64.b64encode(bytes(payload["reserve_size"])).decode()
            return status, data

        self.sdk._json = corrupt
        with self.assertRaises(OprindoError) as caught:
            self.sdk.mark(TINY_AVIF, "image/avif", GENERATOR)
        self.assertEqual(caught.exception.code, "signing_failed")

    def test_signed_stills_preserve_provenance_and_validate_the_correct_binding(self):
        for source, mime in STILLS:
            for action in ["c2pa.created", "c2pa.opened"]:
                with self.subTest(mime=mime, action=action, size=len(source)):
                    result = self.sdk.mark(source, mime, GENERATOR)
                    self.assertEqual(result.mime_type, mime)
                    payload = self.sdk.last_payload
                    self.assertEqual(payload["claim"]["format"], mime)
                    self.assertEqual(payload["claim"]["assertions"][0]["data"]["actions"][0]["action"], action)
                    claim = _active_claim(result.asset, mime)
                    self.assertEqual(base64.b64decode(payload["claim_bytes_b64"]), claim)
                    field = map_value_spans(claim, 0)["instanceID"]
                    self.assertEqual(payload["claim"]["instance_id"], read_text_string(claim, field.start))
                    labels = _labels(claim, "created_assertions")
                    self.assertEqual(labels[0], "c2pa.actions.v2")
                    self.assertFalse(_labels(claim, "gathered_assertions"))
                    avif = mime == "image/avif"
                    self.assertEqual([l for l in labels if l.startswith("c2pa.hash.")],
                                     ["c2pa.hash.bmff.v3" if avif else "c2pa.hash.data"])
                    self.assertEqual("c2pa.ingredient.v3" in labels, action == "c2pa.opened")
                    with c2pa.Reader(mime, io.BytesIO(result.asset)) as reader:
                        active = json.loads(reader.json())["validation_results"]["activeManifest"]
                    success = {entry["code"] for entry in active["success"]}
                    self.assertIn("claimSignature.validated", success)
                    self.assertIn("assertion.bmffHash.match" if avif else "assertion.dataHash.match", success)
                    self.assertTrue(self.sdk.verify(result.asset, mime, allow_hosted=False)["manifest_present"])
                    source = result.asset

    def test_malformed_stores_cannot_be_orphaned_or_signed(self):
        for asset, mime in [(TINY_WEBP, "image/webp"), (TINY_AVIF, "image/avif")]:
            signed = self.sdk.mark(asset, mime, GENERATOR).asset
            [span] = manifest_store_fragments(signed, mime)
            malformed = bytearray(signed)
            # Preserve the container and JUMBF description but corrupt its inner box.
            malformed[span.start + 38:span.end] = bytes(span.end - span.start - 38)
            with self.subTest(mime=mime):
                report = self.sdk.verify(bytes(malformed), mime, allow_hosted=False)
                self.assertTrue(report["manifest_present"])
                self.assertEqual(report["validation_status"][0]["code"], "oprindo.manifestUnreadable")
                with self.assertRaises(OprindoError) as caught:
                    self.sdk.mark(bytes(malformed), mime, GENERATOR)
                self.assertEqual(caught.exception.code, "asset_unreadable")


if __name__ == "__main__":
    unittest.main()
