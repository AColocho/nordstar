# Contributing to Nordstar

Thanks for helping. Nordstar is early, so the most useful contributions
right now are knowledge and documentation.

## Ways to help now

- **Module and DID information:** module addresses, data identifiers (DIDs)
  and what they return, especially for model years other than 2022. Please
  link your source or describe how you observed it.
- **Equipment knowledge:** which packs and options exist per model year and
  market, and how to tell from the car whether a feature is fitted.
- **Documentation:** clearer setup steps, especially adapter and network
  setup on Windows and Linux.
- **Bug reports and questions:** open an issue.

## Contributing data

1. Run the capture wizard (see [Capture your car](README.md#capture-your-car)).
   It asks for your car's details, then guides you through connecting the
   adapter and reading the car, read-only.
2. It removes the VIN, serial numbers and factory record, and saves a JSON
   file into `data/<model>/<year>/` when run from a copy of this
   repository, or into the current folder when you use a downloaded copy.
3. Submit it in a pull request, or attach it to the **Data submission**
   issue form.

The wizard reads the car twice in one run, so one file is all you need.
Run it again after a software update or a repair: the private car ID links
the new file to your earlier ones. See [data/README.md](data/README.md) for what the data is for, and
[docs/capture-format.md](docs/capture-format.md) for the file format.

## Ground rules

- Only read vehicles you own or are authorised to read.
- Nordstar is read-only. Contributions must not add:
  - writing settings or configuration (UDS `0x2E`)
  - clearing fault codes (`0x14`)
  - running routines (`0x31`) or flashing software
  - security-access bypass, key-algorithm reverse engineering, credential
    or PIN recovery, or key programming
- No personal data in issues, pull requests or files: no VINs, serial
  numbers, licence plates, order numbers or location data.
- Report anything that could affect vehicle safety privately, as described
  in [SECURITY.md](SECURITY.md), not in a public issue.

## Code contributions

- Keep pull requests small and focused on one change.
- Automated tests must not need a car. Anyone should be able to run them
  on any computer. Use the fake car in `tools/testdata/fake_car.json`, or add
  your own invented responses to it. Never use real responses that contain a
  VIN or serial number.
- A real-car test is required before merging any change to the capture
  tools or to what is sent to the car. Run the changed tool on a real car and
  report the model year, software version and result in the pull request.
  If you don't have a car to test on, say so, and a maintainer will test it
  before merging. Documentation-only changes don't need a car test.

## Licensing of contributions

Contributions are accepted under the same licence as the part of the
repository they go into:

- **Code and documentation:** GPL-3.0, see [LICENSE](LICENSE).
- **Data** in `data/`: CC BY-SA 4.0, see [data/LICENSE](data/LICENSE).

By opening a pull request or submitting data, you confirm you have the right
to contribute it under that licence.
