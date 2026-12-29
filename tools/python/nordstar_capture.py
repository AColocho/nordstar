# Nordstar capture wizard. Licensed under GPL-3.0, see LICENSE.

import argparse
import datetime
import hashlib
import hmac
import json
import os
import re
import socket
import struct
import sys
import time
import uuid

VERSION = "0.1.0"
TESTER_ADDRESS = 0x0E80   # The only tester address the car is reported to accept.
DISCOVERY_SECONDS = 90
SILENT_STREAK_LIMIT = 3   # silent modules in a row before we suspect the car fell asleep
PASS_GAP_SECONDS = 120    # wait between the two read passes


def port():
    return int(os.environ.get("NORDSTAR_PORT", "13400"))


def reply_timeout():
    return float(os.environ.get("NORDSTAR_TIMEOUT", "5"))


CATALOG_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "catalog", "catalog.json")


def load_catalog(path=CATALOG_PATH):
    """The wizard's lists, DIDs and module map, shared with the Go tool."""
    with open(path, encoding="utf-8") as f:
        return json.load(f)

VIN_SHAPED = re.compile(r"(?=[A-HJ-NPR-Z0-9]*[A-HJ-NPR-Z])(?=[A-HJ-NPR-Z0-9]*[0-9])\b[A-HJ-NPR-Z0-9]{17}\b")


# --------------------------------------------------------------------------- DoIP

class DoIPError(Exception):
    pass


def frame(kind, payload=b""):
    return struct.pack(">BBHI", 0x02, 0xFD, kind, len(payload)) + payload


MAX_MESSAGE = 1 << 20     # largest DoIP message accepted
PENDING_LIMIT = 6         # a request may take at most this many reply timeouts in total


def is_pending(reply):
    return len(reply) == 3 and reply[0] == 0x7F and reply[2] == 0x78


def matches(uds, reply):
    """True if reply answers this request; a late reply to an earlier request does not."""
    if len(reply) >= 2 and reply[0] == 0x7F:
        return reply[1] == uds[0]
    echo = 2 if uds[0] == 0x22 else 1  # the DID, or the sub-function
    return len(reply) > echo and reply[0] == uds[0] + 0x40 and reply[1:1 + echo] == uds[1:1 + echo]


class DoIP:
    """Minimal DoIP client: one TCP connection, any target module."""

    def __init__(self, ip, tester=TESTER_ADDRESS):
        self.ip, self.tester, self.sock = ip, tester, None

    def connect(self):
        self.close()
        self.sock = socket.create_connection((self.ip, port()), timeout=max(reply_timeout(), 3))
        self.sock.sendall(frame(0x0005, struct.pack(">HB4x", self.tester, 0x00)))
        deadline = time.monotonic() + max(reply_timeout(), 3)
        while True:
            kind, payload = self._read(deadline)
            if kind == 0x0006:
                code = payload[4] if len(payload) > 4 else None
                if code != 0x10:
                    raise DoIPError("the car refused the connection (routing activation code "
                                    f"{'none' if code is None else hex(code)})")
                return

    def close(self):
        if self.sock:
            try:
                self.sock.close()
            finally:
                self.sock = None

    def _exact(self, n, deadline):
        data = b""
        while len(data) < n:
            remaining = deadline - time.monotonic()
            try:
                if remaining <= 0:
                    raise socket.timeout()
                self.sock.settimeout(remaining)
                chunk = self.sock.recv(n - len(data))
            except socket.timeout:
                if data:  # part of a message was consumed: the stream can no longer be trusted
                    raise DoIPError("the car stopped in the middle of a message")
                raise
            if not chunk:
                raise ConnectionError("the car closed the connection")
            data += chunk
        return data

    def _read(self, deadline):
        while True:
            version, inverse, kind, length = struct.unpack(">BBHI", self._exact(8, deadline))
            if version ^ inverse != 0xFF:
                raise DoIPError("invalid DoIP header")
            if length > MAX_MESSAGE:
                raise DoIPError("DoIP message too large")
            try:
                payload = self._exact(length, deadline) if length else b""
            except socket.timeout:
                raise DoIPError("the car stopped in the middle of a message")
            if kind == 0x0007:  # alive check: answer and keep reading
                self.sock.sendall(frame(0x0008, struct.pack(">H", self.tester)))
                continue
            return kind, payload

    def request(self, target, uds):
        """Send one UDS request. Returns (reply, nack_code); reply is None if nothing answered."""
        if self.sock is None:
            raise DoIPError("not connected")
        self.sock.sendall(frame(0x8001, struct.pack(">HH", self.tester, target) + uds))
        now = time.monotonic()
        reply, limit = None, now + PENDING_LIMIT * reply_timeout()
        deadline = now + reply_timeout()
        while True:
            try:
                kind, payload = self._read(deadline)
            except socket.timeout:
                return reply, None
            if len(payload) < 4:
                continue
            source, dest = struct.unpack_from(">HH", payload)
            if source != target or dest != self.tester:
                continue
            if kind == 0x8003:
                return reply, payload[4] if len(payload) > 4 else 0
            if kind == 0x8001 and matches(uds, payload[4:]):
                reply = bytes(payload[4:])
                if not is_pending(reply):
                    return reply, None
                deadline = min(time.monotonic() + reply_timeout(), limit)


def valid_vin(vin):
    return vin if vin and VIN_SHAPED.fullmatch(vin) else None


def parse_announcement(packet):
    """(logical address, VIN) from a DoIP vehicle announcement, or None. The VIN stays in memory."""
    if len(packet) < 8:
        return None
    version, inverse, kind, length = struct.unpack_from(">BBHI", packet)
    if version ^ inverse != 0xFF or kind != 0x0004 or length != len(packet) - 8 or length not in (32, 33):
        return None
    return int.from_bytes(packet[25:27], "big"), valid_vin(packet[8:25].decode("ascii", "replace"))


def is_link_local(ip):
    return ip.startswith("169.254.")


def discover(seconds=DISCOVERY_SECONDS):
    """Wait for the car to announce itself; also ask every few seconds. Returns (ip, vin)."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.bind(("", port()))
        end, next_probe = time.monotonic() + seconds, 0.0
        while time.monotonic() < end:
            if time.monotonic() >= next_probe:
                try:  # DoIP vehicle identification request, a read-only discovery message
                    sock.sendto(frame(0x0001), ("169.254.255.255", port()))
                except OSError:
                    pass
                next_probe = time.monotonic() + 3
            sock.settimeout(1)
            try:
                packet, peer = sock.recvfrom(65535)
            except socket.timeout:
                continue
            announced = parse_announcement(packet)
            if announced and is_link_local(peer[0]):  # only the car's own cable network
                return peer[0], announced[1]
    return None, None


def identify(ip, seconds=3):
    """Ask a car at a known IP for its announcement. Returns its VIN (kept in memory) or None."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            try:
                sock.sendto(frame(0x0001), (ip, port()))
            except OSError:
                return None
            sock.settimeout(1)
            try:
                packet, peer = sock.recvfrom(65535)
            except (socket.timeout, OSError):
                continue
            announced = parse_announcement(packet)
            if announced and peer[0] == ip:
                return announced[1]
    return None


def link_local_source():
    """Which local address the OS would use to reach the car. Sends nothing."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        try:
            sock.connect(("169.254.1.1", port()))
            return sock.getsockname()[0]
        except OSError:
            return None


def network_advice():
    if sys.platform == "darwin":
        return [
            "Turn off Internet Sharing (System Settings > General > Sharing).",
            "Set the Ethernet adapter to DHCP (System Settings > Network > your adapter > Details > TCP/IP).",
            "Turn off Wi-Fi while capturing, or route link-local traffic to the adapter:",
            "  sudo route add -net 169.254.0.0/16 -interface <adapter, e.g. en7>",
            "Wait about 30 seconds after plugging in for a 169.254.x.x address.",
        ]
    if sys.platform.startswith("win"):
        return [
            "Set the Ethernet adapter to 'Obtain an IP address automatically'.",
            "Turn off Wi-Fi while capturing.",
            "Wait about 30 seconds after plugging in for a 169.254.x.x address.",
        ]
    return [
        "Give the Ethernet adapter a link-local address, e.g. with NetworkManager:",
        "  nmcli connection modify <connection> ipv4.method link-local",
        "Turn off Wi-Fi while capturing.",
    ]


# --------------------------------------------------------------------------- reading

def classify(last, positive_sid, did=None):
    if last is None:
        return {"status": "no_reply"}
    if not last:
        return {"status": "unexpected", "data": ""}
    if last[0] == 0x7F and len(last) >= 3:
        return {"status": "nrc", "nrc": f"{last[2]:02X}"}
    if last[0] == positive_sid and (did is None or last[1:3] == did):
        return {"status": "ok", "payload": last[3:] if did is not None else last}
    return {"status": "unexpected", "data": last.hex()}


class ConnectionLost(Exception):
    pass


def ask(doip, target, uds):
    """One request, reconnecting once if the connection dropped."""
    for attempt in (1, 2):
        try:
            return doip.request(target, uds)
        except (OSError, DoIPError):
            if attempt == 2:
                raise ConnectionLost()
            try:
                doip.connect()
            except (OSError, DoIPError):
                raise ConnectionLost()


def read_module(doip, ecu, catalog, private):
    """Read one module. Private values (VIN, serials) go into `private`, never the result."""
    target = int(ecu["address"], 16)
    module = {"name": ecu["name"], "address": ecu["address"], "reachable": False, "reads": [], "dtcs": None}
    answered = False

    def request(uds):
        nonlocal answered
        reply, nack = ask(doip, target, uds)
        if nack is not None:
            raise _Nack(nack)
        answered = answered or reply is not None
        return reply

    try:
        if private.get("vin") is None:
            result = classify(request(b"\x22\xF1\x90"), 0x62, b"\xF1\x90")
            if result["status"] == "ok":
                private["vin"] = valid_vin(result["payload"].decode("ascii", "replace"))
        result = classify(request(b"\x22\xF1\x8C"), 0x62, b"\xF1\x8C")
        if result["status"] == "ok":
            private.setdefault("serials", []).append(result["payload"])
        for read in catalog["reads"]:
            did = bytes.fromhex(read["did"])
            result = classify(request(b"\x22" + did), 0x62, did)
            entry = {"did": read["did"], "label": read["label"], "status": result["status"]}
            if result["status"] == "ok":
                entry["data"] = result["payload"].hex()
            elif "nrc" in result:
                entry["nrc"] = result["nrc"]
            elif "data" in result:
                entry["data"] = result["data"]
            module["reads"].append(entry)
        result = classify(request(b"\x19\x02\xFF"), 0x59)
        if result["status"] == "ok":
            dtcs = parse_dtcs(result["payload"])
        else:
            dtcs = {"status": result["status"]}
            for key in ("nrc", "data"):
                if key in result:
                    dtcs[key] = result[key]
        module["dtcs"] = dtcs
    except _Nack as nack:
        module["nack"] = f"{nack.code:02X}"
    module["reachable"] = answered
    return module


def parse_dtcs(body):
    """Fault codes from a 59 02 reply. A malformed reply is kept raw, never shown as "no faults"."""
    if len(body) < 3 or body[1] != 0x02 or (len(body) - 3) % 4:
        return {"status": "unexpected", "data": body.hex()}
    return {"status": "ok", "availability_mask": f"{body[2]:02X}",
            "items": [{"dtc": body[i:i + 3].hex().upper(), "status": f"{body[i + 3]:02X}"}
                      for i in range(3, len(body), 4)]}


class _Nack(Exception):
    def __init__(self, code):
        self.code = code


def contains_identifier(raw, needles):
    """True if raw bytes hold a known VIN/serial, or any VIN-shaped ASCII text."""
    if any(n in raw for n in needles):
        return True
    text = "".join(chr(b) if 48 <= b <= 57 or 65 <= b <= 90 else " " for b in raw)
    return bool(VIN_SHAPED.search(text))


def serials(private):
    """Serials long and varied enough to search for; shorter ones would match ordinary data."""
    return [s for s in private.get("serials", []) if len(s) >= 4 and len(set(s)) >= 3]


def text_forms(private):
    """The VIN and serials as they could appear in text (compared in upper case)."""
    forms = []
    vin = private.get("vin")
    if vin:
        forms += [vin, vin.encode().hex().upper()]
    for s in serials(private):
        forms.append(s.hex().upper())
        if len(s) >= 8 and all(32 < b < 127 for b in s):
            forms.append(s.decode().upper())
    return forms


def scrub(modules, private):
    """Remove any response that contains the VIN or a serial number. Returns the count."""
    needles = []
    vin = private.get("vin")
    if vin:
        needles += [vin.encode(), vin.lower().encode(), vin[-8:].encode()]
    needles += serials(private)
    count = 0
    for module in modules:
        for entry in module["reads"]:
            data = entry.get("data")
            if data and contains_identifier(bytes.fromhex(data), needles):
                for key in ("data", "nrc"):
                    entry.pop(key, None)
                entry["status"] = "redacted"
                count += 1
    return count


def scrub_answers(vehicle, private):
    """Drop typed answers that contain the VIN or a serial number. Returns what was dropped."""
    forms = text_forms(private)
    vin = private.get("vin")
    if vin:
        forms.append(vin[-8:])

    def has(value):
        return any(f in value.upper() for f in forms)

    dropped = [key for key in ("software_version", "notes") if vehicle[key] and has(vehicle[key])]
    for key in dropped:
        vehicle[key] = None
    if any(has(p) for p in vehicle["replaced_parts"]):
        vehicle["replaced_parts"] = [p for p in vehicle["replaced_parts"] if not has(p)]
        dropped.append("replaced_parts")
    return dropped


def leaks(text, private):
    """Final check on the whole file: the VIN or a serial in any form means nothing is written."""
    upper = text.upper()
    return any(f in upper for f in text_forms(private))


# --------------------------------------------------------------------------- wizard

class Quit(Exception):
    pass


class UI:
    def __init__(self, inp, out):
        self.inp, self.out = inp, out

    def say(self, text=""):
        print(text, file=self.out, flush=True)

    def line(self, prompt):
        print(prompt, end="", file=self.out, flush=True)
        value = self.inp.readline()
        if value == "":
            raise Quit("input ended")
        return value.strip()

    def pause(self, text):
        self.say(text)
        self.line("Press Enter to continue. ")

    def heading(self, number, total, title):
        self.say()
        self.say(f"=== {number}/{total} {title} ===")

    def choose(self, title, options, unsure=False):
        options = list(options) + (["Not sure"] if unsure else [])
        while True:
            self.say(title)
            for i, option in enumerate(options, 1):
                self.say(f"  {i}. {option}")
            value = self.line("Enter a number: ")
            if value.isdigit() and 1 <= int(value) <= len(options):
                choice = options[int(value) - 1]
                return "unknown" if unsure and choice == "Not sure" else choice
            self.say(f"Please enter a number from 1 to {len(options)}.")

    def choose_many(self, title, options):
        while True:
            self.say(title)
            for i, option in enumerate(options, 1):
                self.say(f"  {i}. {option}")
            value = self.line("Enter numbers separated by commas, 0 for none, ? if not sure: ").replace(" ", "")
            if value == "?":
                return None
            if value == "0":
                return []
            picks = value.split(",")
            if all(p.isdigit() and 1 <= int(p) <= len(options) for p in picks) and picks != [""]:
                return [options[int(p) - 1] for p in dict.fromkeys(picks)]
            self.say(f"Please enter numbers from 1 to {len(options)}, separated by commas.")

    def text(self, prompt, optional=True):
        while True:
            value = self.line(prompt)
            if VIN_SHAPED.search(value.upper()):
                self.say("That looks like a VIN. Please leave out the VIN and any serial numbers.")
                continue
            if value or optional:
                return value or None

    def yes(self, prompt, default=True):
        value = self.line(prompt + (" [Y/n] " if default else " [y/N] ")).lower()
        return default if not value else value.startswith("y")


STEPS = 7


def ask_vehicle(ui, catalog):
    while True:
        ui.heading(1, STEPS, "About your car")
        model = ui.choose("Which model?", [m["name"] for m in catalog["models"]])
        entry = next(m for m in catalog["models"] if m["name"] == model)
        year = int(ui.choose("Which model year?", [str(y) for y in entry["years"]]))
        market = ui.choose("Where was the car originally sold?", catalog["markets"], unsure=True)
        drivetrain = ui.choose("Which drivetrain?", catalog["drivetrains"], unsure=True)
        packages = ui.choose_many("Which packages does the car have?", catalog["packages"])
        options = ui.choose_many("Which options does the car have?", catalog["options"])
        software = ui.text("Car software version (Settings > System, e.g. P3.02), or Enter to skip: ")
        replaced = []
        if ui.yes("Have any parts been replaced since delivery (e.g. a headlight)?", default=False):
            parts = ui.text("Which parts? Separate with commas: ", optional=False)
            replaced = [p.strip() for p in parts.split(",") if p.strip()]
        notes = ui.text("Anything else we should know (other equipment, modifications)? Enter to skip: ")
        vehicle = {"model": model, "model_year": year, "market": market, "drivetrain": drivetrain,
                   "packages": packages, "options": options, "software_version": software,
                   "replaced_parts": replaced, "notes": notes}
        ui.say()
        ui.say("You entered:")
        for key, value in vehicle.items():
            shown = "not sure" if value is None and key in ("packages", "options") else value
            if isinstance(shown, list):
                shown = ", ".join(shown) or "none"
            ui.say(f"  {key.replace('_', ' ')}: {shown if shown is not None else '-'}")
        if ui.yes("Is this correct?"):
            return vehicle, entry["slug"]


def find_car(ui):
    ui.heading(2, STEPS, "Connect the adapter")
    ui.pause("Park the car in P. Plug the adapter into the OBD port (under the dashboard,\n"
             "driver's side) and connect it to this computer.\n"
             "Unlock the car and open the driver's door to wake it. You don't need to sit in it yet.")
    while True:
        ui.heading(3, STEPS, "Check this computer's network")
        source = link_local_source()
        if source and source.startswith("169.254."):
            ui.say(f"OK: this computer will reach the car from {source}.")
            break
        ui.say("This computer has no link-local (169.254.x.x) address for the car yet"
               + (f" (it would use {source})." if source else "."))
        for tip in network_advice():
            ui.say("  - " + tip)
        if not ui.yes("Check again?"):
            raise Quit("network not ready")
    while True:
        ui.heading(4, STEPS, "Find the car")
        ui.say("Looking for the car...")
        try:
            ip, vin = discover()
        except OSError as exc:
            ui.say(f"Cannot listen on UDP port {port()}: {exc}. Close other diagnostic software and retry.")
            ip = vin = None
        if ip:
            ui.say(f"Car found at {ip}.")
            return ip, vin
        ui.say("The car did not answer. Check the cable, then open and close the driver's door to wake it.")
        manual = ui.line("Press Enter to try again, or type the car's IP address: ")
        if manual:
            return manual, None


def capture(ui, doip, catalog, ecus, private, number):
    ui.say(f"--- Pass {number} of 2 ---")
    modules, streak, i = [], 0, 0
    while i < len(ecus):
        ecu = ecus[i]
        print(f"Step {i + 1} of {len(ecus)}: {ecu['name']} ({ecu['address']}) ... ",
              end="", file=ui.out, flush=True)
        try:
            module = read_module(doip, ecu, catalog, private)
        except ConnectionLost:
            ui.say("connection lost")
            ui.pause("Lost the connection to the car. Make sure it is awake and the cable is in.")
            connect(ui, doip)
            continue
        ok = sum(r["status"] == "ok" for r in module["reads"])
        ui.say("not on this car" if "nack" in module else
               f"{ok} of {len(module['reads'])} read" if module["reachable"] else "no reply")
        modules.append(module)
        i += 1
        streak = 0 if module["reachable"] or "nack" in module else streak + 1
        if streak >= SILENT_STREAK_LIMIT:
            ui.say(f"{streak} modules in a row did not answer. The car may have gone to sleep.")
            if ui.line("Wake it (press the brake or touch the screen), then press Enter to retry, "
                       "or type s to skip: ").lower() != "s":
                del modules[-streak:]
                i -= streak
            streak = 0
    return modules


def connect(ui, doip):
    while True:
        try:
            doip.connect()
            return
        except (OSError, DoIPError) as exc:
            ui.say(f"Could not connect to the car at {doip.ip}: {exc}")
            if not ui.yes("Make sure the car is awake and the cable is in. Try again?"):
                raise Quit("could not connect")


def wait_between_passes(ui, seconds):
    ui.say(f"Second pass in {seconds} seconds. Stay in the car with the screen on.")
    end = time.monotonic() + seconds
    while True:
        remaining = end - time.monotonic()
        if remaining <= 0:
            break
        print(f"\r  {int(remaining + 0.999)} s remaining ", end="", file=ui.out, flush=True)
        time.sleep(min(1, remaining))
    if seconds > 0:
        ui.say()


def nordstar_home():
    return os.environ.get("NORDSTAR_HOME") or os.path.join(os.path.expanduser("~"), ".nordstar")


def local_secret():
    """Random secret kept only on this computer (~/.nordstar/secret), shared by both tools."""
    path = os.path.join(nordstar_home(), "secret")
    try:
        with open(path, encoding="ascii") as f:
            secret = bytes.fromhex(f.read().strip())
        if len(secret) == 32:
            return secret
    except (OSError, ValueError):
        pass
    os.makedirs(nordstar_home(), mode=0o700, exist_ok=True)
    secret = os.urandom(32)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="ascii") as f:
        f.write(secret.hex() + "\n")
    return secret


def car_id(vin):
    """Same car on the same computer gives the same ID; it cannot be turned back into the VIN."""
    if not vin:
        return None
    return hmac.new(local_secret(), vin.encode(), hashlib.sha256).hexdigest()[:32]


def find_repo_root(starts):
    for start in starts:
        path = os.path.abspath(start)
        while True:
            if os.path.isfile(os.path.join(path, "data", "LICENSE")):
                return path
            parent = os.path.dirname(path)
            if parent == path:
                break
            path = parent
    return None


def build_document(vehicle, vehicle_car_id, passes, redacted, implementation="python"):
    return {
        "schema_version": 1,
        "id": str(uuid.uuid4()),
        "car_id": vehicle_car_id,
        "captured_on": datetime.date.today().isoformat(),
        "tool": {"name": "nordstar-capture", "version": VERSION, "implementation": implementation},
        "vehicle": vehicle,
        "passes": [{"pass": n, "modules": modules} for n, modules in enumerate(passes, 1)],
        "redaction": {"fields_removed": ["vin", "serial_numbers", "factory_record", "identification_block"],
                      "responses_redacted": redacted},
    }


def write_document(ui, doc, slug, private, out_dir):
    text = json.dumps(doc, indent=2, ensure_ascii=False) + "\n"
    if leaks(text, private):
        raise Quit("safety check failed: identifying data was found in the output, so nothing was "
                   "written. Please report this as a bug (without the file).")
    year = doc["vehicle"]["model_year"]
    name = f"{year}_{slug}_{doc['id']}.json"
    root = out_dir or find_repo_root([os.getcwd(), os.path.dirname(os.path.abspath(sys.argv[0]))])
    if out_dir:
        folder = out_dir
    elif root:
        folder = os.path.join(root, "data", slug, str(year))
    else:
        folder = os.getcwd()
    os.makedirs(folder, exist_ok=True)
    path = os.path.join(folder, name)
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)
    return path, bool(root) or bool(out_dir)


def summary(ui, modules, second, redacted):
    answered = sum(m["reachable"] for m in modules)
    configs = sum(r["status"] == "ok" and r["label"] in ("car_config", "ecarconfig", "build_list")
                  for m in modules for r in m["reads"])
    faults = sum(int(d["status"], 16) & 0x2F != 0
                 for m in modules if m["dtcs"] and m["dtcs"].get("items") for d in m["dtcs"]["items"])
    ui.say(f"{answered} of {len(modules)} modules answered, {configs} configuration blocks read, "
           f"{faults} fault codes with a failed or pending status.")
    before = {(m["address"], r["did"]): r.get("data") for m in modules for r in m["reads"] if r["status"] == "ok"}
    changed = sum(1 for m in second for r in m["reads"]
                  if r["status"] == "ok" and (m["address"], r["did"]) in before
                  and before[(m["address"], r["did"])] != r.get("data"))
    ui.say(f"{changed} values changed between the two passes.")
    if redacted:
        ui.say(f"{redacted} responses contained identifying data and were removed.")


def run(argv=None, inp=None, out=None, catalog=None):
    inp, out = inp or sys.stdin, out or sys.stdout
    if catalog is None:
        try:
            catalog = load_catalog()
        except (OSError, ValueError) as exc:
            print(f"Cannot read the catalog at {os.path.normpath(CATALOG_PATH)}: {exc}\n"
                  "Run this script from inside the Nordstar repository.", file=out)
            return 1
    p = argparse.ArgumentParser(description="Read-only Polestar 2 capture wizard.")
    p.add_argument("--ip", help="car IP address; skips the connection and discovery steps")
    p.add_argument("--ecus", help="advanced: only read these module addresses, e.g. 1A01,1002")
    p.add_argument("--out-dir", help="advanced: write the file here instead of data/<model>/<year>/")
    p.add_argument("--pass-gap", type=int, default=PASS_GAP_SECONDS,
                   help="advanced: seconds to wait between the two read passes")
    args = p.parse_args(argv)
    ecus = catalog["ecus"]
    if args.ecus:
        wanted = {a.strip().upper() for a in args.ecus.split(",")}
        ecus = [e for e in ecus if e["address"].upper() in wanted]
    ui = UI(inp, out)
    doip = None
    try:
        ui.say(f"Nordstar capture {VERSION}")
        ui.say("This reads your car's module part numbers, configuration and fault codes.")
        ui.say("It is read-only: it never changes settings or clears fault codes.")
        ui.say("The VIN, serial numbers and factory record are never saved.")
        ui.pause("")
        vehicle, slug = ask_vehicle(ui, catalog)
        ip, vin = (args.ip, None) if args.ip else find_car(ui)
        if not is_link_local(ip):
            ui.say(f"Warning: {ip} is not a link-local (169.254.x.x) address. Make sure it is the car.")
        ui.heading(5, STEPS, "Wake the car")
        ui.pause("Now sit in the driver's seat with the gear in P.\n"
                 "Wait until the center screen is on.")
        doip = DoIP(ip)
        connect(ui, doip)
        private = {"vin": vin or identify(ip)}
        ui.heading(6, STEPS, "Read the car")
        ui.say("The car is read twice, a few minutes apart, to tell settings from live values.")
        ui.say("This takes about 10 minutes. Stay in the car.")
        first = capture(ui, doip, catalog, ecus, private, 1)
        if not private.get("vin"):
            raise Quit("the car did not report its VIN, so the file cannot be checked for it. "
                       "Please report this as a bug")
        wait_between_passes(ui, args.pass_gap)
        answered = {m["address"] for m in first if m["reachable"]}
        second = capture(ui, doip, catalog, [e for e in ecus if e["address"] in answered], private, 2)
        ui.heading(7, STEPS, "Remove identifying data and save")
        redacted = scrub(first + second, private)
        dropped = scrub_answers(vehicle, private)
        if dropped:
            ui.say("Removed from your answers because they contained the VIN or a serial number: "
                   + ", ".join(k.replace("_", " ") for k in dropped) + ".")
        doc = build_document(vehicle, car_id(private["vin"]), [first, second], redacted)
        path, in_repo = write_document(ui, doc, slug, private, args.out_dir)
        summary(ui, first, second, redacted)
        ui.say(f"Car ID: {doc['car_id']} (the same for every capture of this car from this computer).")
        ui.say(f"Saved: {path}")
        if in_repo:
            ui.say("Next: commit this file and open a pull request, or attach it to a Data submission issue.")
        else:
            ui.say(f"Next: attach this file to a Data submission issue, or add it to "
                   f"data/{slug}/{vehicle['model_year']}/ in the Nordstar repository.")
        ui.say("You can now unplug the adapter.")
        return 0
    except Quit as exc:
        ui.say(f"\nStopped: {exc}. Nothing was saved.")
        return 1
    except KeyboardInterrupt:
        ui.say("\nStopped. Nothing was saved.")
        return 130
    finally:
        if doip:
            doip.close()


if __name__ == "__main__":
    sys.exit(run())
