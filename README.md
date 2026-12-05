# attackhunt: hunt plans for MITRE ATT&CK techniques

A hunt plan for every technique, pulled by ID, one section at a time. Python 3.11 or later and its standard library
only; this folder can be copied elsewhere as it is. The design is in
`../docs/superpowers/specs/2026-12-04-hunt-plans-design.md`.

## Regenerating the skeletons

The files under `attackhunt/data/attack/` are generated from MITRE's ATT&CK Enterprise 20.1 STIX file. Do not edit
them; written text lives in other folders and is never overwritten.

```sh
python3 -m attackhunt.build --out attackhunt/data/attack                  # downloads the pinned file
python3 -m attackhunt.build --source FILE --out attackhunt/data/attack    # uses a file already downloaded
```

The source URL and the file's SHA-256 are recorded in `attackhunt/data/attack/_meta.json`. Example addresses outside
the documentation ranges are written broken up (`a.b.c[.]d`), and so are home paths (`/Users[/]Shared/`).

## Tests

```sh
cd hunts && python3 -m unittest discover -s tests -v
```

## MITRE ATT&CK

The files under `attackhunt/data/attack/` reproduce content of MITRE ATT&CK.

Copyright 2015-2026, The MITRE Corporation. MITRE ATT&CK and ATT&CK are registered trademarks of The MITRE Corporation.

The MITRE Corporation (MITRE) hereby grants you a non-exclusive, royalty-free license to use ATT&CK® for research,
development, and commercial purposes. Any copy you make for such purposes is authorized provided that you reproduce
MITRE's copyright designation and this license in any such copy.

"© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation."

MITRE does not claim ATT&CK enumerates all possibilities for the types of actions and behaviors documented as part
of its adversary model and framework of techniques. Using the information contained within ATT&CK to address or cover
full categories of techniques will not guarantee full defensive coverage as there may be undisclosed techniques or
variations on existing techniques not documented by ATT&CK.

ALL DOCUMENTS AND THE INFORMATION CONTAINED THEREIN ARE PROVIDED ON AN "AS IS" BASIS AND THE CONTRIBUTOR, THE
ORGANIZATION HE/SHE REPRESENTS OR IS SPONSORED BY (IF ANY), THE MITRE CORPORATION, ITS BOARD OF TRUSTEES, OFFICERS,
AGENTS, AND EMPLOYEES, DISCLAIM ALL WARRANTIES, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO ANY WARRANTY THAT
THE USE OF THE INFORMATION THEREIN WILL NOT INFRINGE ANY RIGHTS OR ANY IMPLIED WARRANTIES OF MERCHANTABILITY OR
FITNESS FOR A PARTICULAR PURPOSE.
