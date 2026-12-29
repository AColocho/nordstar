package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

type fixture struct {
	VIN     string                     `json:"vin"`
	Serials []string                   `json:"serials"`
	ECUs    map[string]json.RawMessage `json:"ecus"`
}

func loadFixture(t *testing.T) fixture {
	b, err := os.ReadFile("../testdata/fake_car.json")
	if err != nil {
		t.Fatal(err)
	}
	var f fixture
	if err := json.Unmarshal(b, &f); err != nil {
		t.Fatal(err)
	}
	return f
}

// fakeCar speaks just enough DoIP to answer from tools/testdata/fake_car.json.
type fakeCar struct {
	ln          net.Listener
	f           fixture
	mu          sync.Mutex
	requests    [][]byte
	aliveReplys int
	silent      bool // no UDP announcement, so the VIN cannot be learned that way
}

func startFakeCar(t *testing.T) *fakeCar {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	c := &fakeCar{ln: ln, f: loadFixture(t)}
	udp, err := net.ListenPacket("udp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { udp.Close() })
	go func() { // answer a vehicle identification request with an announcement holding the VIN
		buf := make([]byte, 65535)
		for {
			n, peer, err := udp.ReadFrom(buf)
			if err != nil {
				return
			}
			c.mu.Lock()
			silent := c.silent
			c.mu.Unlock()
			if n >= 4 && buf[2] == 0x00 && buf[3] == 0x01 && !silent {
				body := append(append([]byte(c.f.VIN), 0x10, 0x02), make([]byte, 13)...)
				udp.WriteTo(frame(0x0004, body), peer)
			}
		}
	}()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go c.handle(conn)
		}
	}()
	t.Setenv("NORDSTAR_PORT", fmt.Sprint(ln.Addr().(*net.TCPAddr).Port))
	t.Setenv("NORDSTAR_TIMEOUT", "0.2")
	t.Setenv("NORDSTAR_HOME", t.TempDir())
	t.Cleanup(func() { ln.Close() })
	return c
}

func (c *fakeCar) handle(conn net.Conn) {
	defer conn.Close()
	for {
		h := make([]byte, 8)
		if _, err := io.ReadFull(conn, h); err != nil {
			return
		}
		payload := make([]byte, binary.BigEndian.Uint32(h[4:]))
		if _, err := io.ReadFull(conn, payload); err != nil {
			return
		}
		switch binary.BigEndian.Uint16(h[2:]) {
		case 0x0005:
			conn.Write(frame(0x0006, []byte{0x0E, 0x80, 0x10, 0x02, 0x10, 0, 0, 0, 0}))
			conn.Write(frame(0x0007, nil)) // alive check, must be answered
		case 0x0008:
			c.mu.Lock()
			c.aliveReplys++
			c.mu.Unlock()
		case 0x8001:
			src, tgt := payload[0:2], payload[2:4]
			uds := payload[4:]
			c.mu.Lock()
			c.requests = append(c.requests, append([]byte(nil), uds...))
			c.mu.Unlock()
			raw, known := c.f.ECUs[hex.EncodeToString(tgt)]
			var kind string
			json.Unmarshal(raw, &kind)
			if known && kind == "nack" {
				conn.Write(frame(0x8003, append(append(append([]byte{}, tgt...), src...), 0x03)))
				continue
			}
			conn.Write(frame(0x8002, append(append(append([]byte{}, tgt...), src...), 0x00)))
			var replies map[string][]string
			if known && json.Unmarshal(raw, &replies) == nil {
				for _, r := range replies[hex.EncodeToString(uds)] {
					b, _ := hex.DecodeString(r)
					conn.Write(frame(0x8001, append(append(append([]byte{}, tgt...), src...), b...)))
				}
			}
		}
	}
}

var answers = []string{
	"",               // welcome
	"1",              // model: Polestar 2
	"3",              // year: 2022
	"1",              // market
	"3",              // drivetrain
	"1,2",            // packages
	"1",              // options
	"P3.02",          // software
	"y",              // replaced parts?
	"left headlight", //
	"test run",       // notes
	"y",              // correct?
	"",               // wake
}

func runWizard(t *testing.T, input []string, cat *Catalog, extra ...string) (int, string, string) {
	dir := t.TempDir()
	args := append([]string{"--ip", "127.0.0.1", "--out-dir", dir, "--pass-gap", "0"}, extra...)
	var out bytes.Buffer
	code := Run(args, strings.NewReader(strings.Join(input, "\n")+"\n"), &out, cat)
	return code, out.String(), dir
}

func onlyFile(t *testing.T, dir string) (string, string) {
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Fatalf("want 1 output file, got %d", len(entries))
	}
	b, err := os.ReadFile(filepath.Join(dir, entries[0].Name()))
	if err != nil {
		t.Fatal(err)
	}
	return entries[0].Name(), string(b)
}

func TestFullCapture(t *testing.T) {
	car := startFakeCar(t)
	code, log, dir := runWizard(t, answers, nil, "--ecus", "1002,1A01,1B31,1C01")
	if code != 0 {
		t.Fatalf("exit %d\n%s", code, log)
	}
	name, text := onlyFile(t, dir)
	if !regexp.MustCompile(`^2022_polestar-2_[0-9a-f-]{36}\.json$`).MatchString(name) {
		t.Errorf("bad file name %q", name)
	}
	vin := car.f.VIN
	for _, needle := range append([]string{vin, strings.ToLower(vin), hex.EncodeToString([]byte(vin)), "127.0.0.1"}, car.f.Serials...) {
		if strings.Contains(text, needle) {
			t.Errorf("output contains %q", needle)
		}
	}
	var doc Document
	if err := json.Unmarshal([]byte(text), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Tool.Implementation != "go" || doc.Vehicle.ModelYear != 2022 || *doc.Vehicle.SoftwareVersion != "P3.02" {
		t.Errorf("vehicle/tool wrong: %+v %+v", doc.Tool, doc.Vehicle)
	}
	mods := map[string]Module{}
	for _, m := range doc.Passes[0].Modules {
		mods[m.Name] = m
	}
	reads := map[string]Read{}
	for _, r := range mods["CEM"].Reads {
		reads[r.DID] = r
	}
	if r := reads["C011"]; r.Status != "ok" || !strings.HasSuffix(*r.Data, "0102030405") {
		t.Errorf("C011 after pending: %+v", r)
	}
	if reads["F106"].Status != "redacted" || reads["F106"].Data != nil {
		t.Errorf("F106 should be redacted: %+v", reads["F106"])
	}
	if reads["F120"].NRC != "31" {
		t.Errorf("F120 nrc: %+v", reads["F120"])
	}
	if doc.Redaction.ResponsesRedacted != 2 { // once per pass
		t.Errorf("redacted = %d", doc.Redaction.ResponsesRedacted)
	}
	if items := *mods["VGM"].DTCs.Items; !reflect.DeepEqual(items, []DTCItem{{"50C054", "2F"}, {"971D57", "40"}}) {
		t.Errorf("VGM dtcs: %+v", items)
	}
	if mods["PAKM"].Reachable || mods["PAKM"].Reads[0].Status != "no_reply" {
		t.Errorf("PAKM: %+v", mods["PAKM"])
	}
	if mods["SRS"].Nack != "03" || len(mods["SRS"].Reads) != 0 {
		t.Errorf("SRS: %+v", mods["SRS"])
	}
	if !strings.Contains(text, `"items": []`) || !strings.Contains(text, `"reads": []`) {
		t.Error("empty lists must be written as [] like the Python version")
	}
	car.mu.Lock()
	defer car.mu.Unlock()
	if car.aliveReplys < 1 {
		t.Error("alive check was not answered")
	}
	for _, uds := range car.requests {
		if uds[0] != 0x22 && !bytes.Equal(uds, []byte{0x19, 0x02, 0xFF}) {
			t.Errorf("non read-only request %x", uds)
		}
		if bytes.Equal(uds, []byte{0x22, 0xF1, 0x14}) || bytes.Equal(uds, []byte{0x22, 0xED, 0xA0}) {
			t.Errorf("must not request %x", uds)
		}
	}
	if !strings.Contains(log, "Step 4 of 4: SRS") {
		t.Error("missing progress output")
	}
}

func TestVINFromAnnouncement(t *testing.T) {
	// Only the CEM: it refuses F190, but the car's announcement gives the VIN.
	car := startFakeCar(t)
	code, log, dir := runWizard(t, answers, nil, "--ecus", "1A01")
	if code != 0 {
		t.Fatalf("exit %d\n%s", code, log)
	}
	doc, text := readDoc(t, dir)
	if strings.Contains(text, hex.EncodeToString([]byte(car.f.VIN))) || !strings.Contains(text, `"status": "redacted"`) {
		t.Fatal("VIN was not removed")
	}
	if doc.CarID == nil {
		t.Error("car_id missing")
	}
}

func TestRefusesWithoutVIN(t *testing.T) {
	car := startFakeCar(t)
	car.mu.Lock()
	car.silent = true
	car.mu.Unlock()
	code, log, dir := runWizard(t, answers, nil, "--ecus", "1A01")
	entries, _ := os.ReadDir(dir)
	if code != 1 || len(entries) != 0 || !strings.Contains(log, "did not report its VIN") {
		t.Fatalf("exit %d, files %d\n%s", code, len(entries), log)
	}
}

func TestSerialInAnswersRemoved(t *testing.T) {
	startFakeCar(t)
	in := append([]string{}, answers...)
	in[10] = "module serial 11223344"
	code, log, dir := runWizard(t, in, nil, "--ecus", "1002,1A01,1B31,1C01")
	if code != 0 {
		t.Fatalf("exit %d\n%s", code, log)
	}
	doc, text := readDoc(t, dir)
	if strings.Contains(text, "11223344") || doc.Vehicle.Notes != nil || !strings.Contains(log, "Removed from your answers") {
		t.Errorf("serial kept in answers\n%s", log)
	}
}

func TestFailedReconnectAsksAgain(t *testing.T) {
	car := startFakeCar(t)
	car.ln.Close()
	var out bytes.Buffer
	u := &UI{r: bufio.NewReader(strings.NewReader("\nn\n")), w: &out}
	cat := loadCatalog()
	_, err := capture(u, NewDoIP("127.0.0.1"), cat, cat.ECUs[:1], &Private{}, 1)
	var q *quitError
	if !errors.As(err, &q) {
		t.Fatalf("want quit, got %v\n%s", err, out.String())
	}
}

func readDoc(t *testing.T, dir string) (Document, string) {
	_, text := onlyFile(t, dir)
	var doc Document
	if err := json.Unmarshal([]byte(text), &doc); err != nil {
		t.Fatal(err)
	}
	return doc, text
}

func TestTwoPasses(t *testing.T) {
	startFakeCar(t)
	code, log, dir := runWizard(t, answers, nil, "--ecus", "1002,1A01,1B31,1C01")
	if code != 0 {
		t.Fatalf("exit %d\n%s", code, log)
	}
	doc, _ := readDoc(t, dir)
	if len(doc.Passes) != 2 || doc.Passes[0].Pass != 1 || doc.Passes[1].Pass != 2 {
		t.Fatalf("passes: %+v", doc.Passes)
	}
	names := []string{}
	for _, m := range doc.Passes[1].Modules {
		names = append(names, m.Name)
	}
	if !reflect.DeepEqual(names, []string{"VGM", "CEM"}) {
		t.Errorf("pass 2 should only re-read modules that answered: %v", names)
	}
	if !strings.Contains(log, "--- Pass 2 of 2 ---") || !strings.Contains(log, "values changed between the two passes") {
		t.Error(log)
	}
}

func TestCarIDStableAndPrivate(t *testing.T) {
	car := startFakeCar(t)
	_, _, dir1 := runWizard(t, answers, nil, "--ecus", "1002")
	_, _, dir2 := runWizard(t, answers, nil, "--ecus", "1002")
	first, _ := readDoc(t, dir1)
	second, text := readDoc(t, dir2)
	if first.CarID == nil || !regexp.MustCompile(`^[0-9a-f]{32}$`).MatchString(*first.CarID) {
		t.Fatalf("car_id: %v", first.CarID)
	}
	if *first.CarID != *second.CarID || first.ID == second.ID {
		t.Error("car_id must be stable and id must differ")
	}
	secretPath := filepath.Join(os.Getenv("NORDSTAR_HOME"), "secret")
	fi, err := os.Stat(secretPath)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("secret file: %v %v", fi, err)
	}
	secret, _ := os.ReadFile(secretPath)
	if strings.Contains(text, strings.TrimSpace(string(secret))) {
		t.Error("secret leaked into output")
	}
	t.Setenv("NORDSTAR_HOME", t.TempDir())
	if other, _ := carID(car.f.VIN); *other == *first.CarID {
		t.Error("another computer must give another ID")
	}
}

func TestRejectsVINInNotes(t *testing.T) {
	startFakeCar(t)
	in := append(append(append([]string{}, answers[:10]...), "my vin is ZZZFAKE0TEST00001", "fine"), answers[11:]...)
	code, log, _ := runWizard(t, in, nil, "--ecus", "1A01")
	if code != 0 || !strings.Contains(log, "looks like a VIN") {
		t.Fatalf("exit %d\n%s", code, log)
	}
}

func TestBadInputAskedAgain(t *testing.T) {
	startFakeCar(t)
	in := append(append(append([]string{}, answers[:2]...), "99", "abc", "3"), answers[3:]...)
	code, log, _ := runWizard(t, in, nil, "--ecus", "1A01")
	if code != 0 || !strings.Contains(log, "Please enter a number from 1 to 7") {
		t.Fatalf("exit %d\n%s", code, log)
	}
}

func TestInputEndingSavesNothing(t *testing.T) {
	startFakeCar(t)
	code, _, dir := runWizard(t, answers[:4], nil)
	entries, _ := os.ReadDir(dir)
	if code != 1 || len(entries) != 0 {
		t.Fatalf("exit %d, files %d", code, len(entries))
	}
}

func TestSilentStreakOffersRetry(t *testing.T) {
	startFakeCar(t)
	cat := loadCatalog()
	cat.ECUs = []ECU{{"X0", "1700"}, {"X1", "1701"}, {"X2", "1702"}}
	_, log, _ := runWizard(t, append(append([]string{}, answers...), "s"), cat)
	if !strings.Contains(log, "3 modules in a row did not answer") {
		t.Fatal(log)
	}
}

func TestCatalogLoads(t *testing.T) {
	c := loadCatalog()
	if len(c.Models) == 0 || len(c.ECUs) != 43 || len(c.Reads) == 0 {
		t.Fatalf("catalog incomplete: %d models, %d ECUs, %d reads", len(c.Models), len(c.ECUs), len(c.Reads))
	}
}

func TestAnnouncement(t *testing.T) {
	vin := loadFixture(t).VIN
	p := frame(0x0004, append(append([]byte(vin), 0x10, 0x02), make([]byte, 13)...))
	if a, v, ok := parseAnnouncement(p); !ok || a != 0x1002 || v != vin {
		t.Errorf("got %x %q %v", a, v, ok)
	}
	unset := frame(0x0004, append(append(make([]byte, 17), 0x10, 0x02), make([]byte, 13)...))
	if _, v, ok := parseAnnouncement(unset); !ok || v != "" {
		t.Errorf("unset VIN: %q %v", v, ok)
	}
	if _, _, ok := parseAnnouncement(frame(0x0001, nil)); ok {
		t.Error("identification request is not an announcement")
	}
	if _, _, ok := parseAnnouncement(p[:len(p)-1]); ok {
		t.Error("truncated packet accepted")
	}
}

func TestVINShape(t *testing.T) {
	if !looksLikeVIN("ZZZFAKE0TEST00001") || looksLikeVIN("00000000000000000") || looksLikeVIN("left headlight replaced") {
		t.Error("VIN detection wrong")
	}
}

func TestShortReplies(t *testing.T) {
	if classify([]byte{}, 0x62, []byte{0xF1, 0x90}).status != "unexpected" {
		t.Error("empty reply")
	}
	if classify(nil, 0x62, []byte{0xF1, 0x90}).status != "no_reply" {
		t.Error("no reply")
	}
}

func unhex(s string) []byte {
	b, _ := hex.DecodeString(s)
	return b
}

func TestMalformedDTCsNotOK(t *testing.T) {
	for _, s := range []string{"5902ff50c054", "5901ff"} {
		if d := parseDTCs(unhex(s)); d.Status != "unexpected" || d.Data == nil {
			t.Errorf("%s: %+v", s, d)
		}
	}
	if d := parseDTCs(unhex("5902ff50c0542f")); !reflect.DeepEqual(*d.Items, []DTCItem{{"50C054", "2F"}}) {
		t.Errorf("%+v", d)
	}
}

func TestLateRepliesIgnored(t *testing.T) {
	uds := unhex("22f120")
	cases := map[string]bool{"62f12001": true, "7f2231": true, "62f12a01": false, "7f1931": false, "": false}
	for r, want := range cases {
		if matches(uds, unhex(r)) != want {
			t.Errorf("matches(%s) != %v", r, want)
		}
	}
	if !matches(unhex("1902ff"), unhex("5902ff")) {
		t.Error("DTC reply")
	}
}

func TestKnownVINFoundAnywhere(t *testing.T) {
	vin := loadFixture(t).VIN
	for _, raw := range [][]byte{[]byte("AB" + vin + "CD"), []byte("x" + strings.ToLower(vin))} {
		s := hex.EncodeToString(raw)
		mods := []Module{{Reads: []Read{{Status: "ok", Data: &s}}}}
		if scrub(mods, &Private{VIN: vin}) != 1 {
			t.Errorf("not removed: %q", raw)
		}
	}
}

func TestLeakCheckCoversSerials(t *testing.T) {
	vin := loadFixture(t).VIN
	priv := &Private{VIN: vin, Serials: [][]byte{unhex("11223344")}}
	if !leaks(`{"notes": "serial 11223344"}`, priv) || !leaks(`{"data": "00`+hex.EncodeToString([]byte(vin))+`"}`, priv) {
		t.Error("leak missed")
	}
	if leaks(`{"notes": "fine"}`, priv) {
		t.Error("false leak")
	}
}

func TestLinkLocal(t *testing.T) {
	if !isLinkLocal("169.254.10.2") || isLinkLocal("192.168.1.20") {
		t.Error("link-local check wrong")
	}
}

// streamPair connects a DoIP client to a raw pipe standing in for the car.
func streamPair(t *testing.T) (*DoIP, net.Conn) {
	t.Setenv("NORDSTAR_TIMEOUT", "0.2")
	car, ours := net.Pipe()
	t.Cleanup(func() { car.Close(); ours.Close() })
	d := NewDoIP("unused")
	d.conn = ours
	go io.Copy(io.Discard, car) // swallow the request
	return d, car
}

func carReply(s string) []byte {
	return frame(0x8001, append([]byte{0x1A, 0x01, 0x0E, 0x80}, unhex(s)...))
}

func TestOversizedMessageRefused(t *testing.T) {
	d, car := streamPair(t)
	go car.Write([]byte{0x02, 0xFD, 0x80, 0x01, 0x40, 0, 0, 0})
	if _, _, err := d.Request(0x1A01, unhex("22f120")); err == nil || err == errTimeout {
		t.Fatalf("want error, got %v", err)
	}
}

func TestHalfMessageIsError(t *testing.T) {
	d, car := streamPair(t)
	go car.Write(carReply("62f12001")[:5])
	if _, _, err := d.Request(0x1A01, unhex("22f120")); err != errPartial {
		t.Fatalf("want errPartial, got %v", err)
	}
}

func TestStaleReplySkipped(t *testing.T) {
	d, car := streamPair(t)
	go car.Write(append(carReply("62f12a09"), carReply("62f12001")...))
	if r, _, err := d.Request(0x1A01, unhex("22f120")); err != nil || hex.EncodeToString(r) != "62f12001" {
		t.Fatalf("got %x %v", r, err)
	}
}

func TestEndlessPendingHasLimit(t *testing.T) {
	d, car := streamPair(t)
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		for {
			select {
			case <-stop:
				return
			case <-time.After(100 * time.Millisecond):
				if _, err := car.Write(carReply("7f2278")); err != nil {
					return
				}
			}
		}
	}()
	start := time.Now()
	r, _, err := d.Request(0x1A01, unhex("22c011"))
	if err != nil || !isPending(r) || time.Since(start) > 3*time.Second {
		t.Fatalf("got %x %v after %v", r, err, time.Since(start))
	}
}
