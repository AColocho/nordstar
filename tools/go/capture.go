// Nordstar capture wizard. Licensed under GPL-3.0, see LICENSE.
package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const version = "0.1.0"

// Output document, schema v1. Field order matches the Python implementation.

type Read struct {
	DID    string  `json:"did"`
	Label  string  `json:"label"`
	Status string  `json:"status"`
	NRC    string  `json:"nrc,omitempty"`
	Data   *string `json:"data,omitempty"`
}

type DTCItem struct {
	DTC    string `json:"dtc"`
	Status string `json:"status"`
}

type DTCs struct {
	Status           string     `json:"status"`
	AvailabilityMask string     `json:"availability_mask,omitempty"`
	Items            *[]DTCItem `json:"items,omitempty"`
	NRC              string     `json:"nrc,omitempty"`
	Data             *string    `json:"data,omitempty"`
}

type Module struct {
	Name      string `json:"name"`
	Address   string `json:"address"`
	Reachable bool   `json:"reachable"`
	Reads     []Read `json:"reads"`
	DTCs      *DTCs  `json:"dtcs"`
	Nack      string `json:"nack,omitempty"`
}

type Vehicle struct {
	Model           string    `json:"model"`
	ModelYear       int       `json:"model_year"`
	Market          string    `json:"market"`
	Drivetrain      string    `json:"drivetrain"`
	Packages        *[]string `json:"packages"`
	Options         *[]string `json:"options"`
	SoftwareVersion *string   `json:"software_version"`
	ReplacedParts   []string  `json:"replaced_parts"`
	Notes           *string   `json:"notes"`
}

type Tool struct {
	Name           string `json:"name"`
	Version        string `json:"version"`
	Implementation string `json:"implementation"`
}

type Redaction struct {
	FieldsRemoved     []string `json:"fields_removed"`
	ResponsesRedacted int      `json:"responses_redacted"`
}

type Pass struct {
	Pass    int      `json:"pass"`
	Modules []Module `json:"modules"`
}

type Document struct {
	SchemaVersion int       `json:"schema_version"`
	ID            string    `json:"id"`
	CarID         *string   `json:"car_id"`
	CapturedOn    string    `json:"captured_on"`
	Tool          Tool      `json:"tool"`
	Vehicle       Vehicle   `json:"vehicle"`
	Passes        []Pass    `json:"passes"`
	Redaction     Redaction `json:"redaction"`
}

// Private holds identifying values used only to detect leaks. Never written.
type Private struct {
	VIN     string
	Serials [][]byte
}

type classified struct {
	status, nrc, data string
	payload           []byte
}

func classify(last []byte, positiveSID byte, did []byte) classified {
	if last == nil {
		return classified{status: "no_reply"}
	}
	if len(last) == 0 {
		return classified{status: "unexpected", data: ""}
	}
	if last[0] == 0x7F && len(last) >= 3 {
		return classified{status: "nrc", nrc: fmt.Sprintf("%02X", last[2])}
	}
	if last[0] == positiveSID && (did == nil || (len(last) >= 3 && bytes.Equal(last[1:3], did))) {
		if did != nil {
			return classified{status: "ok", payload: last[3:]}
		}
		return classified{status: "ok", payload: last}
	}
	return classified{status: "unexpected", data: hex.EncodeToString(last)}
}

var errConnectionLost = errors.New("connection lost")

// ask sends one request, reconnecting once if the connection dropped.
func ask(d *DoIP, target uint16, uds []byte) ([]byte, int, error) {
	for attempt := 1; attempt <= 2; attempt++ {
		reply, nack, err := d.Request(target, uds)
		if err == nil {
			return reply, nack, nil
		}
		if attempt == 2 || d.Connect() != nil {
			break
		}
	}
	return nil, -1, errConnectionLost
}

type nackError struct{ code int }

func (n *nackError) Error() string { return fmt.Sprintf("nack %02X", n.code) }

// readModule reads one module. VIN and serials go into priv, never the result.
func readModule(d *DoIP, ecu ECU, cat *Catalog, priv *Private) (Module, error) {
	t, _ := strconv.ParseUint(ecu.Address, 16, 16)
	target := uint16(t)
	m := Module{Name: ecu.Name, Address: ecu.Address, Reads: []Read{}}
	answered := false
	request := func(uds []byte) ([]byte, error) {
		reply, nack, err := ask(d, target, uds)
		if err != nil {
			return nil, err
		}
		if nack >= 0 {
			return nil, &nackError{nack}
		}
		if reply != nil {
			answered = true
		}
		return reply, nil
	}
	err := func() error {
		if priv.VIN == "" {
			r, err := request([]byte{0x22, 0xF1, 0x90})
			if err != nil {
				return err
			}
			if c := classify(r, 0x62, []byte{0xF1, 0x90}); c.status == "ok" {
				priv.VIN = validVIN(string(c.payload))
			}
		}
		r, err := request([]byte{0x22, 0xF1, 0x8C})
		if err != nil {
			return err
		}
		if c := classify(r, 0x62, []byte{0xF1, 0x8C}); c.status == "ok" {
			priv.Serials = append(priv.Serials, c.payload)
		}
		for _, spec := range cat.Reads {
			did, _ := hex.DecodeString(spec.DID)
			r, err := request(append([]byte{0x22}, did...))
			if err != nil {
				return err
			}
			c := classify(r, 0x62, did)
			entry := Read{DID: spec.DID, Label: spec.Label, Status: c.status}
			switch {
			case c.status == "ok":
				s := hex.EncodeToString(c.payload)
				entry.Data = &s
			case c.nrc != "":
				entry.NRC = c.nrc
			case c.status == "unexpected":
				s := c.data
				entry.Data = &s
			}
			m.Reads = append(m.Reads, entry)
		}
		r, err = request([]byte{0x19, 0x02, 0xFF})
		if err != nil {
			return err
		}
		c := classify(r, 0x59, nil)
		dtcs := &DTCs{Status: c.status, NRC: c.nrc}
		switch c.status {
		case "ok":
			dtcs = parseDTCs(c.payload)
		case "unexpected":
			s := c.data
			dtcs.Data = &s
		}
		m.DTCs = dtcs
		return nil
	}()
	var ne *nackError
	if errors.As(err, &ne) {
		m.Nack = fmt.Sprintf("%02X", ne.code)
	} else if err != nil {
		return m, err
	}
	m.Reachable = answered
	return m, nil
}

// parseDTCs reads fault codes from a 59 02 reply. A malformed reply is kept
// raw, never shown as "no faults".
func parseDTCs(body []byte) *DTCs {
	if len(body) < 3 || body[1] != 0x02 || (len(body)-3)%4 != 0 {
		s := hex.EncodeToString(body)
		return &DTCs{Status: "unexpected", Data: &s}
	}
	items := []DTCItem{}
	for i := 3; i < len(body); i += 4 {
		items = append(items, DTCItem{
			DTC:    strings.ToUpper(hex.EncodeToString(body[i : i+3])),
			Status: fmt.Sprintf("%02X", body[i+3]),
		})
	}
	return &DTCs{Status: "ok", AvailabilityMask: fmt.Sprintf("%02X", body[2]), Items: &items}
}

func distinct(b []byte) int {
	seen := map[byte]bool{}
	for _, x := range b {
		seen[x] = true
	}
	return len(seen)
}

// containsIdentifier reports whether raw holds a known VIN or serial, or any
// VIN-shaped ASCII text.
func containsIdentifier(raw []byte, needles [][]byte) bool {
	for _, n := range needles {
		if bytes.Contains(raw, n) {
			return true
		}
	}
	text := make([]byte, len(raw))
	for i, b := range raw {
		if (b >= '0' && b <= '9') || (b >= 'A' && b <= 'Z') {
			text[i] = b
		} else {
			text[i] = ' '
		}
	}
	return looksLikeVIN(string(text))
}

// serials returns the serials long and varied enough to search for; shorter
// ones would match ordinary data.
func serials(priv *Private) [][]byte {
	var out [][]byte
	for _, s := range priv.Serials {
		if len(s) >= 4 && distinct(s) >= 3 {
			out = append(out, s)
		}
	}
	return out
}

// textForms returns the VIN and serials as they could appear in text
// (compared in upper case).
func textForms(priv *Private) []string {
	var forms []string
	if priv.VIN != "" {
		forms = append(forms, priv.VIN, strings.ToUpper(hex.EncodeToString([]byte(priv.VIN))))
	}
	for _, s := range serials(priv) {
		forms = append(forms, strings.ToUpper(hex.EncodeToString(s)))
		printable := len(s) >= 8
		for _, b := range s {
			printable = printable && b > 32 && b < 127
		}
		if printable {
			forms = append(forms, strings.ToUpper(string(s)))
		}
	}
	return forms
}

// scrub removes any response that contains the VIN or a serial number.
func scrub(modules []Module, priv *Private) int {
	var needles [][]byte
	if priv.VIN != "" {
		needles = append(needles, []byte(priv.VIN), []byte(strings.ToLower(priv.VIN)),
			[]byte(priv.VIN[len(priv.VIN)-8:]))
	}
	needles = append(needles, serials(priv)...)
	count := 0
	for mi := range modules {
		for ri := range modules[mi].Reads {
			r := &modules[mi].Reads[ri]
			if r.Data == nil || *r.Data == "" {
				continue
			}
			raw, _ := hex.DecodeString(*r.Data)
			if containsIdentifier(raw, needles) {
				r.Data, r.NRC, r.Status = nil, "", "redacted"
				count++
			}
		}
	}
	return count
}

// scrubAnswers drops typed answers that contain the VIN or a serial number,
// and returns what was dropped.
func scrubAnswers(v *Vehicle, priv *Private) []string {
	forms := textForms(priv)
	if priv.VIN != "" {
		forms = append(forms, priv.VIN[len(priv.VIN)-8:])
	}
	has := func(value string) bool {
		for _, f := range forms {
			if strings.Contains(strings.ToUpper(value), f) {
				return true
			}
		}
		return false
	}
	var dropped []string
	if v.SoftwareVersion != nil && has(*v.SoftwareVersion) {
		v.SoftwareVersion = nil
		dropped = append(dropped, "software_version")
	}
	if v.Notes != nil && has(*v.Notes) {
		v.Notes = nil
		dropped = append(dropped, "notes")
	}
	kept := []string{}
	for _, p := range v.ReplacedParts {
		if !has(p) {
			kept = append(kept, p)
		}
	}
	if len(kept) != len(v.ReplacedParts) {
		v.ReplacedParts = kept
		dropped = append(dropped, "replaced_parts")
	}
	return dropped
}

// leaks is the final check on the whole file: the VIN or a serial in any
// form means nothing is written.
func leaks(text string, priv *Private) bool {
	upper := strings.ToUpper(text)
	for _, f := range textForms(priv) {
		if strings.Contains(upper, f) {
			return true
		}
	}
	return false
}

func newUUID() string {
	b := make([]byte, 16)
	rand.Read(b)
	b[6] = b[6]&0x0F | 0x40
	b[8] = b[8]&0x3F | 0x80
	h := hex.EncodeToString(b)
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

func nordstarHome() string {
	if h := os.Getenv("NORDSTAR_HOME"); h != "" {
		return h
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".nordstar")
}

// localSecret is a random secret kept only on this computer
// (~/.nordstar/secret), shared by both tools.
func localSecret() ([]byte, error) {
	path := filepath.Join(nordstarHome(), "secret")
	if b, err := os.ReadFile(path); err == nil {
		if s, err := hex.DecodeString(strings.TrimSpace(string(b))); err == nil && len(s) == 32 {
			return s, nil
		}
	}
	if err := os.MkdirAll(nordstarHome(), 0o700); err != nil {
		return nil, err
	}
	s := make([]byte, 32)
	if _, err := rand.Read(s); err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, []byte(hex.EncodeToString(s)+"\n"), 0o600); err != nil {
		return nil, err
	}
	return s, nil
}

// carID is the same for the same car on the same computer, and cannot be
// turned back into the VIN.
func carID(vin string) (*string, error) {
	if vin == "" {
		return nil, nil
	}
	secret, err := localSecret()
	if err != nil {
		return nil, err
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(vin))
	id := hex.EncodeToString(mac.Sum(nil))[:32]
	return &id, nil
}

func buildDocument(v Vehicle, id *string, passes [][]Module, redacted int) Document {
	ps := []Pass{}
	for i, modules := range passes {
		ps = append(ps, Pass{Pass: i + 1, Modules: modules})
	}
	return Document{
		SchemaVersion: 1,
		ID:            newUUID(),
		CarID:         id,
		CapturedOn:    time.Now().Format("2006-01-02"),
		Tool:          Tool{Name: "nordstar-capture", Version: version, Implementation: "go"},
		Vehicle:       v,
		Passes:        ps,
		Redaction: Redaction{
			FieldsRemoved:     []string{"vin", "serial_numbers", "factory_record", "identification_block"},
			ResponsesRedacted: redacted,
		},
	}
}

func findRepoRoot(starts []string) string {
	for _, start := range starts {
		path, err := filepath.Abs(start)
		if err != nil {
			continue
		}
		for {
			if fi, err := os.Stat(filepath.Join(path, "data", "LICENSE")); err == nil && !fi.IsDir() {
				return path
			}
			parent := filepath.Dir(path)
			if parent == path {
				break
			}
			path = parent
		}
	}
	return ""
}

func encodeDocument(doc Document) (string, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(doc); err != nil {
		return "", err
	}
	return buf.String(), nil
}

func writeDocument(doc Document, slug string, priv *Private, outDir string) (string, bool, error) {
	text, err := encodeDocument(doc)
	if err != nil {
		return "", false, err
	}
	if leaks(text, priv) {
		return "", false, quit("safety check failed: identifying data was found in the output, so nothing " +
			"was written. Please report this as a bug (without the file)")
	}
	year := doc.Vehicle.ModelYear
	name := fmt.Sprintf("%d_%s_%s.json", year, slug, doc.ID)
	cwd, _ := os.Getwd()
	exe, _ := os.Executable()
	root := outDir
	if root == "" {
		root = findRepoRoot([]string{cwd, filepath.Dir(exe)})
	}
	folder := cwd
	switch {
	case outDir != "":
		folder = outDir
	case root != "":
		folder = filepath.Join(root, "data", slug, strconv.Itoa(year))
	}
	if err := os.MkdirAll(folder, 0o755); err != nil {
		return "", false, err
	}
	path := filepath.Join(folder, name)
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		return "", false, err
	}
	return path, root != "", nil
}
