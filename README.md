# Nordstar

Nordstar is an independent, open-source project to read diagnostics and
configuration from the Polestar 2, starting with model year 2022. It
connects to the car through the OBD-II port over DoIP (ISO 13400) and UDS
(ISO 14229), the same industry-standard protocols that dealer tools use.

The long-term goal is a community map of the Polestar 2 car configuration:
which settings exist, what they do, and how they differ between model years,
markets and equipment. That map is built from data that owners contribute.
Following by an editing tool to allow owners the ability to enable, disable,
or customize some of these features. 

> Nordstar is not affiliated with, endorsed by or supported by Polestar or
> Volvo Cars. It is not a replacement for VIDA or other authorised service
> tools.

## Status

Early research. What works so far, tested on one 2022 Polestar 2:

- **Discovery:** the car announces itself over DoIP when it wakes up, and a
  passive listener finds its IP address without sending anything.
- **Read-only dump:** 43 known modules can be queried for identification
  (hardware and software part numbers), configuration blocks and fault codes.
  40 of them answered on the test car.
- **Car configuration:** the CEM (Central Electronic Module) returns its
  configuration blocks (DIDs `C011`, `F106` and `C010`) without security
  access. They are raw binary and not decoded yet. Decoding them is what
  the contributed data is for.
- **Fault codes:** readable from every module that supports them, including
  status bits that separate real faults from tests that have not run.

## Roadmap

1. Collect dumps from many cars and decode the configuration blocks by
   comparing cars with known equipment.
2. Map configs based on features, model, and year of vehicle.

## What you need

- A Polestar 2 (2022 is the only verified model year so far).
- A wired OBD-II to Ethernet adapter that supports DoIP (often sold as a
  "VOE" or "ENET" cable).
- A computer with an Ethernet port or adapter.

## Capture your car

The capture wizard walks you through every step: entering your car's
details, connecting the adapter, finding the car, reading every module and
saving a JSON file into `data/<model>/<year>/`. It removes the VIN, serial
numbers and other identifying data automatically.

Pick whichever is easiest; they all do exactly the same thing:

- **Download** (nothing to install): get the file for your computer from
  the [latest release](https://github.com/AColocho/nordstar/releases/latest):

  | Computer | File |
  | --- | --- |
  | Mac with Apple silicon (M1 or newer) | `nordstar-capture-darwin-arm64` |
  | Mac with Intel | `nordstar-capture-darwin-amd64` |
  | Windows | `nordstar-capture-windows-amd64.exe` |
  | Linux | `nordstar-capture-linux-amd64` or `-linux-arm64` |

  On macOS and Linux, make it runnable first:
  ```
  chmod +x nordstar-capture-darwin-arm64
  ./nordstar-capture-darwin-arm64
  ```
  The file is not signed by Apple, so macOS blocks it the first time. Run
  `xattr -d com.apple.quarantine nordstar-capture-darwin-arm64`, or
  right-click the file in Finder and choose **Open**. Windows may show a
  SmartScreen warning: choose **More info**, then **Run anyway**.

  A downloaded copy saves the file in the folder you ran it from. Attach it
  to the **Data submission** issue form.
- **Python** (3.9 or newer, nothing to install), from a copy of this
  repository:
  ```
  python3 tools/python/nordstar_capture.py
  ```
- **Go**, building it yourself from a copy of this repository:
  ```
  cd tools/go && go build -o nordstar-capture . && ./nordstar-capture
  ```

Expect it to take 10 to 15 minutes. The car is read twice, about 2 minutes
apart, so settings can be told apart from live values. The
file format is described in [docs/capture-format.md](docs/capture-format.md).

## Safety

- Nordstar is read-only by design right now. It only sends UDS
  ReadDataByIdentifier (`0x22`) and ReadDTCInformation (`0x19`) requests. It
  never writes settings, clears fault codes, flashes software, runs routines
  or requests security access.
- Only connect with the car parked, in **P**, with the parking brake on.
- Using third-party diagnostic equipment may affect your warranty. Polestar's
  owner's manual disclaims responsibility for non-authorised OBD equipment.
- You use Nordstar at your own risk. The software comes with **no warranty**,
  as set out in sections 15 and 16 of the GPL-3.0.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). [data/README.md](data/README.md) 
describes how they will work. To report a safety or security issue, 
see [SECURITY.md](SECURITY.md).

## Acknowledgements

The module address map comes from
[martti/polestar-diag](https://github.com/martti/polestar-diag), which
verified it against captures from a 2022 Polestar 2.

## Licence

- **Code:** GPL-3.0, see [LICENSE](LICENSE).
- **Contributed data** in [`data/`](data/): CC BY-SA 4.0, see [data/LICENSE](data/LICENSE).
