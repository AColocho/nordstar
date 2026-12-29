import io
import json
import os
import socket
import struct
import tempfile
import threading
import unittest
from unittest import mock

import nordstar_capture as nc

HERE = os.path.dirname(os.path.abspath(__file__))
def load(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


FIXTURE = json.loads(load(os.path.join(HERE, "..", "testdata", "fake_car.json")))
TESTER = nc.TESTER_ADDRESS


def read_frame(conn):
    header = b""
    while len(header) < 8:
        chunk = conn.recv(8 - len(header))
        if not chunk:
            return None, None
        header += chunk
    _, _, kind, length = struct.unpack(">BBHI", header)
    payload = b""
    while len(payload) < length:
        payload += conn.recv(length - len(payload))
    return kind, payload


class FakeCar:
    """Speaks just enough DoIP to answer from tools/testdata/fake_car.json."""

    def __init__(self, fixture=FIXTURE):
        self.fixture, self.requests, self.alive_replies, self.announce = fixture, [], 0, True
        self.closed = False
        self.server = socket.create_server(("127.0.0.1", 0))
        self.port = self.server.getsockname()[1]
        self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp.bind(("127.0.0.1", self.port))
        self._serve_thread = threading.Thread(target=self.serve, daemon=True)
        self._serve_thread.start()
        threading.Thread(target=self.serve_udp, daemon=True).start()

    def serve_udp(self):
        """Answer a vehicle identification request with an announcement holding the VIN."""
        while True:
            try:
                packet, peer = self.udp.recvfrom(65535)
            except OSError:
                return
            if packet[2:4] == b"\x00\x01" and self.announce:
                body = self.fixture["vin"].encode() + b"\x10\x02" + bytes(13)
                self.udp.sendto(nc.frame(0x0004, body), peer)

    def serve(self):
        while not self.closed:
            try:
                conn, _ = self.server.accept()
            except OSError:
                return
            if self.closed:
                conn.close()
                return
            threading.Thread(target=self.handle, args=(conn,), daemon=True).start()

    def handle(self, conn):
        with conn:
            while True:
                kind, payload = read_frame(conn)
                if kind is None:
                    return
                if kind == 0x0005:
                    conn.sendall(nc.frame(0x0006, struct.pack(">HHB4x", TESTER, 0x1002, 0x10)))
                    conn.sendall(nc.frame(0x0007))  # alive check, must be answered
                elif kind == 0x0008:
                    self.alive_replies += 1
                elif kind == 0x8001:
                    source, target = struct.unpack_from(">HH", payload)
                    uds = payload[4:]
                    self.requests.append(uds)
                    ecu = self.fixture["ecus"].get(f"{target:04x}")
                    if ecu == "nack":
                        conn.sendall(nc.frame(0x8003, struct.pack(">HHB", target, source, 0x03)))
                        continue
                    conn.sendall(nc.frame(0x8002, struct.pack(">HHB", target, source, 0x00)))
                    if isinstance(ecu, dict):
                        for reply in ecu.get(uds.hex(), []):
                            conn.sendall(nc.frame(0x8001, struct.pack(">HH", target, source)
                                                  + bytes.fromhex(reply)))

    def close(self):
        self.closed = True
        try:
            self.server.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.server.close()
        self.udp.close()
        self._serve_thread.join(timeout=1)


ANSWERS = [
    "",              # welcome
    "1",             # model: Polestar 2
    "3",             # year: 2022
    "1",             # market
    "3",             # drivetrain
    "1,2",           # packages
    "1",             # options
    "P3.02",         # software
    "y",             # replaced parts?
    "left headlight",
    "test run",      # notes
    "y",             # correct?
    "",              # wake
]


class CaptureTests(unittest.TestCase):
    def setUp(self):
        self.car = FakeCar()
        self.home = tempfile.mkdtemp()
        self.env = mock.patch.dict(os.environ, {"NORDSTAR_PORT": str(self.car.port),
                                                "NORDSTAR_TIMEOUT": "0.2",
                                                "NORDSTAR_HOME": self.home})
        self.env.start()
        self.out_dir = tempfile.mkdtemp()

    def tearDown(self):
        self.env.stop()
        self.car.close()

    def run_wizard(self, answers=ANSWERS, ecus="1002,1A01,1B31,1C01"):
        out = io.StringIO()
        code = nc.run(["--ip", "127.0.0.1", "--ecus", ecus, "--out-dir", self.out_dir, "--pass-gap", "0"],
                      io.StringIO("\n".join(answers) + "\n"), out)
        files = os.listdir(self.out_dir)
        return code, out.getvalue(), files

    def test_full_capture(self):
        code, log, files = self.run_wizard()
        self.assertEqual(code, 0, log)
        self.assertEqual(len(files), 1)
        self.assertRegex(files[0], r"^2022_polestar-2_[0-9a-f-]{36}\.json$")
        text = load(os.path.join(self.out_dir, files[0]))
        doc = json.loads(text)

        # Identifying data never reaches the file.
        vin = FIXTURE["vin"]
        for needle in [vin, vin.lower(), vin.encode().hex()] + FIXTURE["serials"]:
            self.assertNotIn(needle, text)
        self.assertNotIn("127.0.0.1", text)

        self.assertEqual(doc["vehicle"], {
            "model": "Polestar 2", "model_year": 2022, "market": "United States",
            "drivetrain": "Long range dual motor", "packages": ["Pilot", "Plus"],
            "options": ["Pixel LED headlights"], "software_version": "P3.02",
            "replaced_parts": ["left headlight"], "notes": "test run"})
        modules = {m["name"]: m for m in doc["passes"][0]["modules"]}
        vgm, cem = modules["VGM"], modules["CEM"]
        reads = {r["did"]: r for r in cem["reads"]}
        self.assertEqual(reads["C011"]["status"], "ok")             # answered after "pending"
        self.assertTrue(reads["C011"]["data"].endswith("0102030405"))
        self.assertEqual(reads["F106"]["status"], "redacted")       # contained the VIN
        self.assertEqual(reads["F120"], {"did": "F120", "label": "diagnostic_part_number",
                                         "status": "nrc", "nrc": "31"})
        self.assertEqual(doc["redaction"]["responses_redacted"], 2)  # once per pass
        self.assertEqual(vgm["dtcs"]["items"], [{"dtc": "50C054", "status": "2F"},
                                                {"dtc": "971D57", "status": "40"}])
        self.assertEqual(cem["dtcs"], {"status": "ok", "availability_mask": "FF", "items": []})
        self.assertFalse(modules["PAKM"]["reachable"])
        self.assertEqual(modules["PAKM"]["reads"][0]["status"], "no_reply")
        self.assertEqual(modules["SRS"]["nack"], "03")
        self.assertEqual(modules["SRS"]["reads"], [])
        self.assertGreaterEqual(self.car.alive_replies, 1)
        self.assertIn("Step 4 of 4: SRS", log)

    def test_two_passes(self):
        code, log, files = self.run_wizard()
        self.assertEqual(code, 0, log)
        doc = json.loads(load(os.path.join(self.out_dir, files[0])))
        self.assertEqual([p["pass"] for p in doc["passes"]], [1, 2])
        # Pass 2 only re-reads modules that answered in pass 1.
        self.assertEqual([m["name"] for m in doc["passes"][1]["modules"]], ["VGM", "CEM"])
        self.assertIn("--- Pass 2 of 2 ---", log)
        self.assertIn("values changed between the two passes", log)

    def test_car_id_is_stable_and_private(self):
        _, _, files = self.run_wizard()
        first = json.loads(load(os.path.join(self.out_dir, files[0])))
        os.remove(os.path.join(self.out_dir, files[0]))
        _, _, files = self.run_wizard()
        text = load(os.path.join(self.out_dir, files[0]))
        second = json.loads(text)
        self.assertRegex(first["car_id"], r"^[0-9a-f]{32}$")
        self.assertEqual(first["car_id"], second["car_id"])
        self.assertNotEqual(first["id"], second["id"])
        secret_path = os.path.join(self.home, "secret")
        self.assertEqual(os.stat(secret_path).st_mode & 0o777, 0o600)
        self.assertNotIn(load(secret_path).strip(), text)
        import hashlib
        self.assertNotIn(hashlib.sha256(FIXTURE["vin"].encode()).hexdigest()[:32], text)
        # Another computer (another secret) gives a different ID for the same car.
        os.environ["NORDSTAR_HOME"] = tempfile.mkdtemp()
        self.assertNotEqual(nc.car_id(FIXTURE["vin"]), first["car_id"])

    def test_vin_from_announcement(self):
        # Only the CEM: it refuses F190, but the car's announcement gives the VIN.
        code, log, files = self.run_wizard(ecus="1A01")
        self.assertEqual(code, 0, log)
        text = load(os.path.join(self.out_dir, files[0]))
        self.assertNotIn(FIXTURE["vin"].encode().hex(), text)
        self.assertIn('"status": "redacted"', text)
        self.assertIsNotNone(json.loads(text)["car_id"])

    def test_refuses_without_vin(self):
        self.car.announce = False
        code, log, files = self.run_wizard(ecus="1A01")
        self.assertEqual(code, 1)
        self.assertEqual(files, [])
        self.assertIn("did not report its VIN", log)

    def test_serial_in_answers_is_removed(self):
        answers = list(ANSWERS)
        answers[10] = "module serial 11223344"
        code, log, files = self.run_wizard(answers)
        self.assertEqual(code, 0, log)
        text = load(os.path.join(self.out_dir, files[0]))
        self.assertNotIn("11223344", text)
        self.assertIsNone(json.loads(text)["vehicle"]["notes"])
        self.assertIn("Removed from your answers", log)

    def test_failed_reconnect_asks_again(self):
        doip = nc.DoIP("127.0.0.1")  # never connected, and the car is gone
        self.car.close()
        ui = nc.UI(io.StringIO("\nn\n"), io.StringIO())
        catalog = nc.load_catalog()
        with self.assertRaises(nc.Quit):
            nc.capture(ui, doip, catalog, catalog["ecus"][:1], {}, 1)

    def test_read_only(self):
        self.run_wizard()
        self.assertTrue(self.car.requests)
        for uds in self.car.requests:
            self.assertIn(uds[0], (0x22, 0x19), uds.hex())
            if uds[0] == 0x19:
                self.assertEqual(uds, b"\x19\x02\xFF")
        self.assertNotIn(bytes.fromhex("22f114"), self.car.requests)
        self.assertNotIn(bytes.fromhex("22eda0"), self.car.requests)

    def test_rejects_vin_in_notes(self):
        answers = list(ANSWERS)
        answers[10:11] = ["my vin is ZZZFAKE0TEST00001", "fine"]
        code, log, files = self.run_wizard(answers)
        self.assertEqual(code, 0, log)
        self.assertIn("looks like a VIN", log)

    def test_bad_input_is_asked_again(self):
        answers = list(ANSWERS)
        answers[2:3] = ["99", "abc", "3"]
        code, log, _ = self.run_wizard(answers)
        self.assertEqual(code, 0, log)
        self.assertIn("Please enter a number from 1 to 7", log)

    def test_input_ending_saves_nothing(self):
        code, log, files = self.run_wizard(ANSWERS[:4])
        self.assertEqual(code, 1)
        self.assertEqual(files, [])

    def test_silent_streak_offers_retry(self):
        # Four unknown addresses: the fake car acknowledges but never answers.
        catalog = dict(nc.load_catalog(), ecus=[{"name": f"X{i}", "address": f"17{i:02X}"} for i in range(3)])
        out = io.StringIO()
        nc.run(["--ip", "127.0.0.1", "--out-dir", self.out_dir, "--pass-gap", "0"],
               io.StringIO("\n".join(ANSWERS + ["s"]) + "\n"), out, catalog)
        self.assertIn("3 modules in a row did not answer", out.getvalue())


class UnitTests(unittest.TestCase):
    def test_catalog_loads(self):
        catalog = nc.load_catalog()
        self.assertEqual(len(catalog["ecus"]), 43)
        self.assertTrue(catalog["models"] and catalog["reads"])

    def test_missing_catalog_is_explained(self):
        out = io.StringIO()
        with mock.patch.object(nc, "CATALOG_PATH", "/nonexistent/catalog.json"), \
             mock.patch.object(nc.load_catalog, "__defaults__", ("/nonexistent/catalog.json",)):
            self.assertEqual(nc.run([], io.StringIO(""), out), 1)
        self.assertIn("Run this script from inside the Nordstar repository", out.getvalue())

    def test_announcement(self):
        packet = nc.frame(0x0004, FIXTURE["vin"].encode() + b"\x10\x02" + bytes(13))
        self.assertEqual(nc.parse_announcement(packet), (0x1002, FIXTURE["vin"]))
        unset = nc.frame(0x0004, b"\x00" * 17 + b"\x10\x02" + bytes(13))  # VIN not configured
        self.assertEqual(nc.parse_announcement(unset), (0x1002, None))
        self.assertIsNone(nc.parse_announcement(nc.frame(0x0001)))
        self.assertIsNone(nc.parse_announcement(packet[:-1]))

    def test_vin_shape(self):
        self.assertTrue(nc.VIN_SHAPED.search("ZZZFAKE0TEST00001"))
        self.assertFalse(nc.VIN_SHAPED.search("00000000000000000"))
        self.assertFalse(nc.VIN_SHAPED.search("left headlight replaced"))

    def test_short_and_empty_replies(self):
        self.assertEqual(nc.classify(b"", 0x62, b"\xF1\x90")["status"], "unexpected")
        self.assertEqual(nc.classify(None, 0x62, b"\xF1\x90")["status"], "no_reply")

    def test_malformed_dtcs_are_not_ok(self):
        self.assertEqual(nc.parse_dtcs(bytes.fromhex("5902ff50c054"))["status"], "unexpected")
        self.assertEqual(nc.parse_dtcs(bytes.fromhex("5901ff"))["status"], "unexpected")
        self.assertEqual(nc.parse_dtcs(bytes.fromhex("5902ff50c0542f"))["items"],
                         [{"dtc": "50C054", "status": "2F"}])

    def test_late_replies_are_ignored(self):
        uds = bytes.fromhex("22f120")
        self.assertTrue(nc.matches(uds, bytes.fromhex("62f12001")))
        self.assertTrue(nc.matches(uds, bytes.fromhex("7f2231")))
        self.assertFalse(nc.matches(uds, bytes.fromhex("62f12a01")))   # answer to another DID
        self.assertFalse(nc.matches(uds, bytes.fromhex("7f1931")))     # refusal of another service
        self.assertFalse(nc.matches(uds, b""))
        self.assertTrue(nc.matches(bytes.fromhex("1902ff"), bytes.fromhex("5902ff")))

    def test_known_vin_found_anywhere(self):
        vin = FIXTURE["vin"]
        for raw in (b"AB" + vin.encode() + b"CD", b"x" + vin.lower().encode()):
            modules = [{"reads": [{"status": "ok", "data": raw.hex()}]}]
            self.assertEqual(nc.scrub(modules, {"vin": vin}), 1, raw)

    def test_leak_check_covers_serials(self):
        private = {"vin": FIXTURE["vin"], "serials": [bytes.fromhex("11223344")]}
        self.assertTrue(nc.leaks('{"notes": "serial 11223344"}', private))
        self.assertTrue(nc.leaks('{"data": "00' + FIXTURE["vin"].encode().hex() + '"}', private))
        self.assertFalse(nc.leaks('{"notes": "fine"}', private))

    def test_link_local(self):
        self.assertTrue(nc.is_link_local("169.254.10.2"))
        self.assertFalse(nc.is_link_local("192.168.1.20"))


class StreamTests(unittest.TestCase):
    """The DoIP client against a raw socket pair."""

    def setUp(self):
        self.car, ours = socket.socketpair()
        self.doip = nc.DoIP("unused")
        self.doip.sock = ours
        self.env = mock.patch.dict(os.environ, {"NORDSTAR_TIMEOUT": "0.2"})
        self.env.start()

    def tearDown(self):
        self.env.stop()
        self.car.close()
        self.doip.close()

    def reply(self, hex_uds):
        return nc.frame(0x8001, struct.pack(">HH", 0x1A01, TESTER) + bytes.fromhex(hex_uds))

    def test_oversized_message_is_refused(self):
        self.car.sendall(struct.pack(">BBHI", 0x02, 0xFD, 0x8001, 1 << 30))
        with self.assertRaises(nc.DoIPError):
            self.doip.request(0x1A01, bytes.fromhex("22f120"))

    def test_half_message_is_an_error_not_a_timeout(self):
        self.car.sendall(self.reply("62f12001")[:5])
        with self.assertRaises(nc.DoIPError):
            self.doip.request(0x1A01, bytes.fromhex("22f120"))

    def test_stale_reply_is_skipped(self):
        self.car.sendall(self.reply("62f12a09") + self.reply("62f12001"))
        self.assertEqual(self.doip.request(0x1A01, bytes.fromhex("22f120")), (bytes.fromhex("62f12001"), None))

    def test_endless_pending_has_a_limit(self):
        stop = threading.Event()

        def pending():
            while not stop.wait(0.1):
                try:
                    self.car.sendall(self.reply("7f2278"))
                except OSError:
                    return
        threading.Thread(target=pending, daemon=True).start()
        started = nc.time.monotonic()
        reply, _ = self.doip.request(0x1A01, bytes.fromhex("22c011"))
        stop.set()
        self.assertEqual(reply, bytes.fromhex("7f2278"))
        self.assertLess(nc.time.monotonic() - started, 3)

    def test_scrub_ignores_low_entropy_serials(self):
        modules = [{"reads": [{"status": "ok", "data": "00000000"}]}]
        self.assertEqual(nc.scrub(modules, {"serials": [b"\x00\x00\x00\x00"]}), 0)


if __name__ == "__main__":
    unittest.main()
