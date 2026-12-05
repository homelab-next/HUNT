"""A small data folder for tests: real skeletons copied, written files invented."""

import shutil
from pathlib import Path

from attackhunt.library import DATA

IDS = ["T1059", "T1059.001", "T1053.005", "T1110.003", "T1136", "T1136.001", "T1136.002", "T1136.003", "T1595"]

MODULE = '''title = "Process creation"
what = "A record of each program start."
attributes = ["process image", "parent process", "command line", "user"]
retention = "Thirty days."
blind_spots = "Code run inside an already running process starts nothing."
benign_noise = "Management agents start many processes."
'''

PLAN = '''author = "writer-model"
hypothesis = "An account ran PowerShell to fetch and run code on a host."
benign = "Administrators run scripts from management hosts."
blind = "Code run without a new process is not seen."
next = ["T1053.005"]

[[evidence]]
id = "process-creation"
need = "required"
platform = "Windows"

[[steps]]
platform = "Windows"
look = "PowerShell started by an office program."
suspicious = "An encoded command or a download in the command line."
carry = "host, user, command line"
basis = "analytic:AN1252"

[disposition]
confirm = "The decoded command fetches code from outside."
refute = "The script is a known administration script."
open = "The command cannot be decoded."
'''

TRIAGE = '''author = "writer-model"
hypothesis = "A new account was made to keep access."
benign = "Joiners get accounts."
blind = "Accounts made before the record begins."
next = []

[[triage]]
if = "The account exists on one host only."
then = "T1136.001"

[[triage]]
if = "The account is in the directory."
then = "T1136.002"

[disposition]
confirm = "Nobody asked for the account."
refute = "A request names it."
open = "The maker cannot be named."
'''


def make_data(tmp, plans=None, modules=None, records=None, bindings=None, ids=IDS):
    data = Path(tmp) / "data"
    (data / "attack").mkdir(parents=True)
    for number in ids:
        shutil.copy(DATA / "attack" / f"{number}.json", data / "attack" / f"{number}.json")
    for folder, files in (("techniques", plans), ("evidence", modules), ("records", records), ("bindings", bindings)):
        (data / folder).mkdir()
        for name, text in (files or {}).items():
            (data / folder / f"{name}.toml").write_text(text, encoding="utf-8")
    return data
