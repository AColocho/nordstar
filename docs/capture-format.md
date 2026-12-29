# Capture file format (schema version 1)

The capture wizard writes one JSON file per capture to
`data/<model-slug>/<model_year>/<model_year>_<model-slug>_<id>.json`.
The Python and Go versions produce byte-for-byte identical files from the
same car and answers.

## Example

```json
{
  "schema_version": 1,
  "id": "3f1c9e2a-7b4d-4c1e-9a2f-0d8e6b5c4a31",
  "car_id": "9b2e41c07d5a8f36e1c4b70a2d9f5e18",
  "captured_on": "2026-12-21",
  "tool": {"name": "nordstar-capture", "version": "0.1.0", "implementation": "python"},
  "vehicle": {
    "model": "Polestar 2",
    "model_year": 2022,
    "market": "United States",
    "drivetrain": "Long range dual motor",
    "packages": ["Pilot", "Plus"],
    "options": ["Pixel LED headlights"],
    "software_version": "P3.02",
    "replaced_parts": ["left headlight"],
    "notes": null
  },
  "passes": [
    {
      "pass": 1,
      "modules": [
        {
          "name": "CEM",
          "address": "1A01",
          "reachable": true,
          "reads": [
            {"did": "F120", "label": "diagnostic_part_number", "status": "ok", "data": "12345678414120"},
            {"did": "F106", "label": "ecarconfig", "status": "redacted"},
            {"did": "C011", "label": "car_config", "status": "ok", "data": "0a0b0c0d..."}
          ],
          "dtcs": {"status": "ok", "availability_mask": "FF",
                   "items": [{"dtc": "B12345", "status": "20"}]}
        },
        {"name": "SRS", "address": "1C01", "reachable": false, "reads": [], "dtcs": null, "nack": "03"}
      ]
    },
    {
      "pass": 2,
      "modules": [
        {"name": "CEM", "address": "1A01", "reachable": true, "reads": ["..."], "dtcs": {"...": "..."}}
      ]
    }
  ],
  "redaction": {
    "fields_removed": ["vin", "serial_numbers", "factory_record", "identification_block"],
    "responses_redacted": 2
  }
}
```

## Top level

| Field | Type | Meaning |
|---|---|---|
| `schema_version` | integer | Always `1` for this format. |
| `id` | string | Random UUID v4 for this file. Not derived from the car. |
| `car_id` | string | Private car ID, see below. The wizard refuses to save a capture without the VIN, so this is always set. |
| `captured_on` | string | Local date of the capture, `YYYY-MM-DD`. No time of day. |
| `tool` | object | `name`, `version`, and `implementation` (`python` or `go`). |
| `vehicle` | object | Details entered in the wizard, see below. |
| `passes` | array | Two read passes, about 2 minutes apart, see below. |
| `redaction` | object | What was removed, see below. |

## `vehicle`

| Field | Type | Meaning |
|---|---|---|
| `model` | string | From the catalog, e.g. `Polestar 2`. |
| `model_year` | integer | From the catalog. |
| `market` | string | Country the car was originally sold in, or `unknown`. |
| `drivetrain` | string | From the catalog, or `unknown`. |
| `packages` | array or null | Selected packages. `[]` means none, `null` means "not sure". |
| `options` | array or null | Selected options. Same rules as `packages`. |
| `software_version` | string or null | Car software version as typed, e.g. `P3.02`. |
| `replaced_parts` | array | Parts replaced since delivery, as typed. `[]` if none. |
| `notes` | string or null | Free text. Text that looks like a VIN is rejected. |

Typed answers that turn out to contain the VIN or a module serial number are set to `null`, or removed from `replaced_parts`, before saving.

The lists come from [`tools/catalog/catalog.json`](../tools/catalog/catalog.json).

## `car_id`

Links captures of the same car without revealing it. It is the first 32 hex
characters of HMAC-SHA256 of the VIN, keyed with a random 32-byte secret
that the wizard creates in `~/.nordstar/secret` on the contributor's
computer. Both the Python and Go tools use the same secret file.

- The same car captured on the same computer always gets the same `car_id`,
  so captures from different days (for example before and after a software
  update) can be compared.
- Without the secret, the ID cannot be turned back into the VIN. A plain
  hash of the VIN would not be safe, because VINs follow a fixed pattern
  and can be guessed back from the hash.
- A different computer creates a different secret, and so a different ID.
  To keep the same ID, copy `~/.nordstar/secret` to the new computer.
  Never share or publish the secret.

## `passes[]`

The car is read twice in one run. Bytes that change between the passes are
live values (counters, clocks, sensor readings), not configuration.

| Field | Type | Meaning |
|---|---|---|
| `pass` | integer | `1` or `2`. |
| `modules` | array | One entry per module read, in catalog order. Pass 2 only re-reads the modules that answered in pass 1. |

## `passes[].modules[]`

| Field | Type | Meaning |
|---|---|---|
| `name`, `address` | string | Module short name and DoIP logical address (hex). |
| `reachable` | boolean | `true` if the module sent any reply at all. |
| `reads` | array | One entry per DID in the catalog. Empty if the gateway rejected the module. |
| `dtcs` | object or null | Result of ReadDTCInformation, reportDTCByStatusMask `0xFF`. `null` if the gateway rejected the module. |
| `nack` | string | Only present when the gateway rejected the module (DoIP NACK code, hex). `03` means the address is unknown on this car. |

### `reads[]`

| Field | Meaning |
|---|---|
| `did` | Data identifier, hex. |
| `label` | Name from the catalog, e.g. `car_config`. |
| `status` | `ok`, `nrc` (module refused), `no_reply`, `unexpected` or `redacted`. |
| `data` | With `ok`: the payload as lowercase hex, without the `62 <DID>` header. With `unexpected`: the whole reply. |
| `nrc` | With `nrc`: the negative response code, hex. `31` means the module does not have this DID. |

DIDs read from every module: `F120` diagnostic part number, `F12A` and
`F12B` hardware part numbers, `F12E` software part numbers, `F106`
eCarConfig, `C010` build list, `C011` car configuration.

### `dtcs`

| Field | Meaning |
|---|---|
| `status` | `ok`, `nrc`, `no_reply` or `unexpected`. |
| `availability_mask` | With `ok`: the status bits this module supports, hex. |
| `items` | With `ok`: each fault code (`dtc`, 3 bytes hex) and its status byte (`status`, hex). |
| `nrc` | With `nrc`: the negative response code. `11` means the module does not support fault codes. |
| `data` | With `unexpected`: the whole reply as hex, for example a truncated fault-code list. |

Status `40` or `50` alone means "test not completed" and is not a fault.
Bits `01` (failed now), `04` (pending), `08` (confirmed) and `20` (failed
since last clear) indicate real faults.

## `redaction`

| Field | Meaning |
|---|---|
| `fields_removed` | Always `vin`, `serial_numbers`, `factory_record`, `identification_block`. The VIN and serials are read only to detect leaks and are never written; the factory record and identification block are not requested at all. |
| `responses_redacted` | How many `reads`, across both passes, were replaced with `status: redacted` because they contained the VIN, a serial number or VIN-shaped text. |

## Requests sent

Only UDS ReadDataByIdentifier (`0x22`) and ReadDTCInformation (`0x19 02 FF`),
from tester address `0x0E80`, over one DoIP connection. Discovery listens for
the vehicle announcement and also sends DoIP vehicle identification requests
(`0x0001`). Nothing else is sent.
