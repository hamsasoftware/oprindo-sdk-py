# oprindo

Python SDK for [Oprindo](https://oprindo.com) — C2PA signing identity and
implementation evidence for generative-AI providers.

## Your content stays local

With the `c2pa` extra installed, `mark()` assembles and embeds the C2PA manifest
**on your machine** — only the claim (kilobytes of metadata and hashes) is sent to
Oprindo. **Your media bytes never leave your process in this mode.**

Without the extra, `mark()` refuses to run unless you explicitly pass
`allow_full_service=True`, which transmits the asset to the hosted marking endpoint.
The choice is always yours and always explicit.

## Install

Use Python 3.10 or later in a virtual environment. Install the
[PyPI package](https://pypi.org/project/oprindo/1.1.0/) with the `c2pa` extra
for local signing and verification.

```sh
python -m pip install "oprindo[c2pa]==1.1.0"
```

Follow the [sandbox quickstart](https://oprindo.com/guide#sandbox-quickstart)
for a test key, sample JPEG and script to sign, verify and find the evidence
record. For hosted verification and evidence only, omit `[c2pa]`.

### Alternative installation from a GitHub release

[Download the 1.1.0 wheel](https://github.com/hamsasoftware/oprindo-sdk-py/releases/download/v1.1.0/oprindo-1.1.0-py3-none-any.whl)
and verify it against the [GitHub release checksum](https://github.com/hamsasoftware/oprindo-sdk-py/releases/download/v1.1.0/SHA256SUMS).
Run `python -m pip install "./oprindo-1.1.0-py3-none-any.whl[c2pa]"` from the
download directory. The PyPI wheel has its own checksum on PyPI.

## Mark

```python
import os
from oprindo import Oprindo

client = Oprindo(api_key=os.environ["OPRINDO_API_KEY"])

with open("generated.jpg", "rb") as f:
    result = client.mark(f.read(), "image/jpeg", generator={"name": "YourProduct", "version": "1.0.0"})

with open("generated.marked.jpg", "wb") as f:
    f.write(result.asset)

print(result.trust_state, result.evidence_id)
```

Since version 1.0.1, the SDK sends the actual claim to the broker and embeds its complete
COSE signature, including the signing certificate and timestamp. The SDK
validates the completed asset before returning it. Production rejects the
older digest-only signing flow with `claim_bytes_required`; upgrade from 1.0.0.
A trusted result requires both a trusted credential and a validated timestamp.

Every signature carries an explicit trust state (`sandbox`, `pre_conformance`, or
`trusted`) — never blurred. Test-key signatures carry a visible sandbox marker.

### Still WebP and AVIF

Version 1.1.0 enables all four formats by default. Use `extended_formats=False`
to limit a client to JPEG and PNG. Try both new formats with a sandbox key.

```python
import os
from pathlib import Path
from oprindo import Oprindo

api_key = os.environ["OPRINDO_API_KEY"]
if not api_key.startswith("opr_test_"):
    raise ValueError("Set a sandbox API key")
client = Oprindo(api_key=api_key)
for ext in ("webp", "avif"):
    mime = f"image/{ext}"
    result = client.mark(
        Path(f"generated.{ext}").read_bytes(), mime,
        generator={"name": "Sandbox demo", "version": "1.0.0"},
    )
    report = client.verify(result.asset, mime, allow_hosted=False)
    print(result.trust_state, report["manifest_present"], report["validation_status"])
    Path(f"generated.marked.{ext}").write_bytes(result.asset)
```

The SDK supports lossy, lossless and transparent WebP, and single-frame
AVIF with one local extent per coded item and optional matching alpha. It
excludes animation, AVIF grids, differently sized thumbnails, extra AV1
configuration units and auxiliary Merkle boxes. Inputs and signed files must fit
within 50 MiB, 12,000 pixels per side and 50 megapixels. The local SDK checks the
size with the manifest in place before requesting a signature. If the result
would exceed 50 MiB, marking fails with `payload_too_large`.

Check `validation_status` even if `manifest_present` is false. Disabled formats
return `oprindo.unsupportedFormat`. Failed header checks return
`oprindo.assetUnreadable`. Embedded stores the reader cannot interpret return
`oprindo.manifestUnreadable` and the SDK refuses to mark them again.

### Provenance actions

Omit `actions` and the SDK inspects the asset and picks the correct inception
action:

| Input | Action asserted |
| --- | --- |
| No prior manifest | `c2pa.created` + `digitalSourceType: trainedAlgorithmicMedia` |
| Already carries provenance | `c2pa.opened`, with the prior manifest referenced as a `parentOf` ingredient |

This matters for conformance. C2PA requires the inception action to reflect
origin: asserting `c2pa.created` over content that arrived with a manifest
claims an origin you cannot vouch for. Accordingly:

- `c2pa.created` on an asset that already carries provenance is **refused**.
- `c2pa.opened` must not carry a `digitalSourceType` — the origin of content you
  opened is the parent manifest's to state — and is refused if there is nothing
  to open.
- An asset whose existing provenance cannot be read is **refused rather than
  marked**, because "unreadable" is not "absent".

## Verify

```python
report = client.verify(asset_bytes, "image/jpeg")
```

Local when the `c2pa` extra is installed; hosted otherwise. The C2PA
Conformance Program CA and TSA trust lists ship with the package and are loaded
on the local path, so a credential chaining to a listed root reads as trusted
and certificate validity is judged at the trusted timestamp rather than at
"now".

## Conformance

The hosted Oprindo 1.1.0 service is listed as a Generator Product at Assurance
Level 1 in the [C2PA Conforming Products List](https://spec.c2pa.org/conformance-explorer/)
under record `01a28171-10ad-729f-9d5f-7336a9b94b80`. The assessment covers generation
and validation of embedded credentials in JPEG, PNG, still WebP and single-image
AVIF. It applies to the hosted backend. This SDK has no separate certification.

For content-local marking the SDK applies the following controls.

- Every assertion goes in `created_assertions`. The `gathered_assertions` list stays empty.
- The actions assertion appears **first** in `created_assertions`.
- Validation and ingredient ingestion load the CA and TSA trust lists.
- The inception action reflects the asset's origin.

The second is not reachable through c2pa-rs configuration — it assembles claims
in a fixed order that never puts actions first when a claim thumbnail or
ingredient is present. The SDK therefore stages a local manifest, permutes the claim before sending
it to the broker, then embeds both the permuted claim and the broker's complete
COSE response into the manifest store. The permutation moves raw CBOR byte slices, so the
claim keeps its exact length and JUMBF box lengths stay valid. See
`oprindo/_claim_order.py`.

## Evidence

```python
records = client.evidence(from_ts="2026-08-01")
```

Append-only, hash-chained implementation-evidence records, mapped to EU
Transparency Code Section 1 measures.

## Scope

This SDK helps you implement and evidence Article 50 marking measures. Compliance
depends on your complete implementation and circumstances. Nothing here is legal
advice.

## License

Apache-2.0
