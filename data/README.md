# Contributed vehicle data

## What this data is for

Each Polestar 2 stores its car configuration in the CEM (Central Electronic
Module) as binary blocks. Nobody has published what each byte means. By
collecting dumps from many cars together with the equipment each car is
known to have, we can find which bytes change with which feature, model
year, market or software version.

A dump from a single car tells us little. Many dumps with good equipment
details tell us a lot.

## How the data is organised

Each capture is one JSON file, sorted by model and model year:

```
data/
  polestar-2/
    2022/
      2022_polestar-2_3f1c9e2a-....json
      2022_polestar-2_8b07d4c1-....json
    2023/
      ...
```

The file name is the model year, the model and a random ID. The ID is not
derived from the car, so nothing in the name identifies you or your vehicle.

Each file holds:

- **vehicle:** the details entered in the wizard: model, year, market,
  drivetrain, packages, options, software version, replaced parts, notes.
- **modules:** for each of the 43 known modules, its part numbers,
  configuration blocks and fault codes, as raw hex, plus whether it
  answered.
- **redaction:** what was removed, and how many responses were dropped
  because they contained identifying data.

The full format is in [docs/capture-format.md](../docs/capture-format.md).

Each file contains two read passes, taken about 2 minutes apart in the
same run. Bytes that change between them are live values, not configuration.

Each file also carries a private car ID. It is the same for every
capture of the same car from the same computer, so captures from different
days can be linked, but it cannot be turned back into the VIN. See
[docs/capture-format.md](../docs/capture-format.md#car_id).

## What is removed

The capture wizard never saves:

- the VIN, module serial numbers, the factory record or the identification
  block
- any response that contains the VIN, a serial number, or anything shaped
  like a VIN
- your IP address, computer name, or the time of day (only the date is kept)

Before saving, it checks the whole file for the VIN and serial numbers
again and refuses to write anything if it finds one. It also refuses to
save if the car did not report its VIN, because the file could not be
checked for it.

## Licence

Everything in this directory is licensed under the
[Creative Commons Attribution-ShareAlike 4.0 International](https://creativecommons.org/licenses/by-sa/4.0/)
licence (CC BY-SA 4.0). The full text is in [LICENSE](LICENSE).

You may share and adapt this data, including commercially, if you:

- credit "Nordstar contributors" and link to this repository, and
- release any adapted version of the data under **CC BY-SA 4.0**.

The Nordstar source code is licensed separately under GPL-3.0 (see the
repository's top-level `LICENSE`).

## Contributor confirmation

By submitting data to this directory, you confirm that:

1. the data comes from a vehicle you own or are authorised to read, and
2. you release your submission under CC BY-SA 4.0.
