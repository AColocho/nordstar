// Nordstar capture wizard. Licensed under GPL-3.0, see LICENSE.
//
// Read-only Polestar 2 capture wizard. Walks you through connecting to the
// car, reads every known module with UDS ReadDataByIdentifier (0x22) and
// ReadDTCInformation (0x19) only, removes the VIN, serial numbers and other
// identifying data, and writes a JSON file for the Nordstar data set.
package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/AColocho/nordstar/tools/catalog"
)

func main() {
	os.Exit(Run(os.Args[1:], os.Stdin, os.Stdout, nil))
}

// The lists come from tools/catalog/catalog.json, embedded at build time.
var catalogJSON = catalog.JSON

type Model struct {
	Name  string `json:"name"`
	Slug  string `json:"slug"`
	Years []int  `json:"years"`
}

type ReadSpec struct {
	DID   string `json:"did"`
	Label string `json:"label"`
}

type ECU struct {
	Name    string `json:"name"`
	Address string `json:"address"`
}

type Catalog struct {
	CatalogVersion int        `json:"catalog_version"`
	Models         []Model    `json:"models"`
	Markets        []string   `json:"markets"`
	Drivetrains    []string   `json:"drivetrains"`
	Packages       []string   `json:"packages"`
	Options        []string   `json:"options"`
	Reads          []ReadSpec `json:"reads"`
	ECUs           []ECU      `json:"ecus"`
}

func loadCatalog() *Catalog {
	var c Catalog
	if err := json.Unmarshal(catalogJSON, &c); err != nil {
		panic("embedded catalog is invalid: " + err.Error())
	}
	return &c
}

const (
	steps             = 7
	silentStreakLimit = 3   // silent modules in a row before we suspect the car fell asleep
	passGapSeconds    = 120 // wait between the two read passes
)

var vinShaped = regexp.MustCompile(`\b[A-HJ-NPR-Z0-9]{17}\b`)

func looksLikeVIN(s string) bool {
	for _, m := range vinShaped.FindAllString(strings.ToUpper(s), -1) {
		letter, digit := false, false
		for _, r := range m {
			letter = letter || unicode.IsLetter(r)
			digit = digit || unicode.IsDigit(r)
		}
		if letter && digit {
			return true
		}
	}
	return false
}

type quitError struct{ reason string }

func (q *quitError) Error() string { return q.reason }
func quit(reason string) error     { return &quitError{reason} }

type UI struct {
	r *bufio.Reader
	w io.Writer
}

func (u *UI) say(a ...any) { fmt.Fprintln(u.w, a...) }

func (u *UI) line(prompt string) (string, error) {
	fmt.Fprint(u.w, prompt)
	s, err := u.r.ReadString('\n')
	if err != nil && s == "" {
		return "", quit("input ended")
	}
	return strings.TrimSpace(s), nil
}

func (u *UI) pause(text string) error {
	u.say(text)
	_, err := u.line("Press Enter to continue. ")
	return err
}

func (u *UI) heading(n int, title string) {
	u.say()
	u.say(fmt.Sprintf("=== %d/%d %s ===", n, steps, title))
}

func (u *UI) choose(title string, options []string, unsure bool) (string, error) {
	opts := append([]string(nil), options...)
	if unsure {
		opts = append(opts, "Not sure")
	}
	for {
		u.say(title)
		for i, o := range opts {
			u.say(fmt.Sprintf("  %d. %s", i+1, o))
		}
		v, err := u.line("Enter a number: ")
		if err != nil {
			return "", err
		}
		if n, err := strconv.Atoi(v); err == nil && isDigits(v) && n >= 1 && n <= len(opts) {
			if unsure && opts[n-1] == "Not sure" {
				return "unknown", nil
			}
			return opts[n-1], nil
		}
		u.say(fmt.Sprintf("Please enter a number from 1 to %d.", len(opts)))
	}
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// chooseMany returns nil for "not sure", an empty list for "none".
func (u *UI) chooseMany(title string, options []string) (*[]string, error) {
	for {
		u.say(title)
		for i, o := range options {
			u.say(fmt.Sprintf("  %d. %s", i+1, o))
		}
		v, err := u.line("Enter numbers separated by commas, 0 for none, ? if not sure: ")
		if err != nil {
			return nil, err
		}
		v = strings.ReplaceAll(v, " ", "")
		if v == "?" {
			return nil, nil
		}
		if v == "0" {
			empty := []string{}
			return &empty, nil
		}
		picks, ok, seen := []string{}, v != "", map[string]bool{}
		for _, p := range strings.Split(v, ",") {
			n, err := strconv.Atoi(p)
			if err != nil || !isDigits(p) || n < 1 || n > len(options) {
				ok = false
				break
			}
			if !seen[p] {
				seen[p] = true
				picks = append(picks, options[n-1])
			}
		}
		if ok {
			return &picks, nil
		}
		u.say(fmt.Sprintf("Please enter numbers from 1 to %d, separated by commas.", len(options)))
	}
}

func (u *UI) text(prompt string, optional bool) (*string, error) {
	for {
		v, err := u.line(prompt)
		if err != nil {
			return nil, err
		}
		if looksLikeVIN(v) {
			u.say("That looks like a VIN. Please leave out the VIN and any serial numbers.")
			continue
		}
		if v != "" {
			return &v, nil
		}
		if optional {
			return nil, nil
		}
	}
}

func (u *UI) yes(prompt string, def bool) (bool, error) {
	suffix := " [y/N] "
	if def {
		suffix = " [Y/n] "
	}
	v, err := u.line(prompt + suffix)
	if err != nil {
		return false, err
	}
	if v == "" {
		return def, nil
	}
	return strings.HasPrefix(strings.ToLower(v), "y"), nil
}

func askVehicle(u *UI, cat *Catalog) (Vehicle, string, error) {
	for {
		u.heading(1, "About your car")
		names := []string{}
		for _, m := range cat.Models {
			names = append(names, m.Name)
		}
		model, err := u.choose("Which model?", names, false)
		if err != nil {
			return Vehicle{}, "", err
		}
		var entry Model
		for _, m := range cat.Models {
			if m.Name == model {
				entry = m
			}
		}
		years := []string{}
		for _, y := range entry.Years {
			years = append(years, strconv.Itoa(y))
		}
		yearText, err := u.choose("Which model year?", years, false)
		if err != nil {
			return Vehicle{}, "", err
		}
		year, _ := strconv.Atoi(yearText)
		market, err := u.choose("Where was the car originally sold?", cat.Markets, true)
		if err != nil {
			return Vehicle{}, "", err
		}
		drivetrain, err := u.choose("Which drivetrain?", cat.Drivetrains, true)
		if err != nil {
			return Vehicle{}, "", err
		}
		packages, err := u.chooseMany("Which packages does the car have?", cat.Packages)
		if err != nil {
			return Vehicle{}, "", err
		}
		options, err := u.chooseMany("Which options does the car have?", cat.Options)
		if err != nil {
			return Vehicle{}, "", err
		}
		software, err := u.text("Car software version (Settings > System, e.g. P3.02), or Enter to skip: ", true)
		if err != nil {
			return Vehicle{}, "", err
		}
		replaced := []string{}
		ok, err := u.yes("Have any parts been replaced since delivery (e.g. a headlight)?", false)
		if err != nil {
			return Vehicle{}, "", err
		}
		if ok {
			parts, err := u.text("Which parts? Separate with commas: ", false)
			if err != nil {
				return Vehicle{}, "", err
			}
			for _, p := range strings.Split(*parts, ",") {
				if p = strings.TrimSpace(p); p != "" {
					replaced = append(replaced, p)
				}
			}
		}
		notes, err := u.text("Anything else we should know (other equipment, modifications)? Enter to skip: ", true)
		if err != nil {
			return Vehicle{}, "", err
		}
		v := Vehicle{Model: model, ModelYear: year, Market: market, Drivetrain: drivetrain,
			Packages: packages, Options: options, SoftwareVersion: software,
			ReplacedParts: replaced, Notes: notes}
		u.say()
		u.say("You entered:")
		list := func(p *[]string) string {
			if p == nil {
				return "not sure"
			}
			if len(*p) == 0 {
				return "none"
			}
			return strings.Join(*p, ", ")
		}
		opt := func(p *string) string {
			if p == nil {
				return "-"
			}
			return *p
		}
		replacedText := strings.Join(replaced, ", ")
		if replacedText == "" {
			replacedText = "none"
		}
		for _, row := range [][2]string{
			{"model", model}, {"model year", strconv.Itoa(year)}, {"market", market},
			{"drivetrain", drivetrain}, {"packages", list(packages)}, {"options", list(options)},
			{"software version", opt(software)}, {"replaced parts", replacedText}, {"notes", opt(notes)},
		} {
			u.say(fmt.Sprintf("  %s: %s", row[0], row[1]))
		}
		correct, err := u.yes("Is this correct?", true)
		if err != nil {
			return Vehicle{}, "", err
		}
		if correct {
			return v, entry.Slug, nil
		}
	}
}

func findCar(u *UI) (string, string, error) {
	u.heading(2, "Connect the adapter")
	if err := u.pause("Park the car in P. Plug the adapter into the OBD port (under the dashboard,\n" +
		"driver's side) and connect it to this computer.\n" +
		"Unlock the car and open the driver's door to wake it. You don't need to sit in it yet."); err != nil {
		return "", "", err
	}
	for {
		u.heading(3, "Check this computer's network")
		source := linkLocalSource()
		if strings.HasPrefix(source, "169.254.") {
			u.say(fmt.Sprintf("OK: this computer will reach the car from %s.", source))
			break
		}
		msg := "This computer has no link-local (169.254.x.x) address for the car yet."
		if source != "" {
			msg = fmt.Sprintf("This computer has no link-local (169.254.x.x) address for the car yet (it would use %s).", source)
		}
		u.say(msg)
		for _, tip := range networkAdvice() {
			u.say("  - " + tip)
		}
		again, err := u.yes("Check again?", true)
		if err != nil {
			return "", "", err
		}
		if !again {
			return "", "", quit("network not ready")
		}
	}
	for {
		u.heading(4, "Find the car")
		u.say("Looking for the car...")
		ip, vin, err := discover(discoverySeconds)
		if err != nil {
			u.say(fmt.Sprintf("Cannot listen on UDP port %d: %v. Close other diagnostic software and retry.", port(), err))
		}
		if ip != "" {
			u.say(fmt.Sprintf("Car found at %s.", ip))
			return ip, vin, nil
		}
		u.say("The car did not answer. Check the cable, then open and close the driver's door to wake it.")
		manual, err := u.line("Press Enter to try again, or type the car's IP address: ")
		if err != nil {
			return "", "", err
		}
		if manual != "" {
			return manual, "", nil
		}
	}
}

func capture(u *UI, d *DoIP, cat *Catalog, ecus []ECU, priv *Private, number int) ([]Module, error) {
	u.say(fmt.Sprintf("--- Pass %d of 2 ---", number))
	modules := []Module{}
	streak := 0
	for i := 0; i < len(ecus); {
		ecu := ecus[i]
		fmt.Fprintf(u.w, "Step %d of %d: %s (%s) ... ", i+1, len(ecus), ecu.Name, ecu.Address)
		m, err := readModule(d, ecu, cat, priv)
		if errors.Is(err, errConnectionLost) || (err != nil && m.Name == "") {
			u.say("connection lost")
			if err := u.pause("Lost the connection to the car. Make sure it is awake and the cable is in."); err != nil {
				return nil, err
			}
			if err := connect(u, d); err != nil {
				return nil, err
			}
			continue
		} else if err != nil {
			return nil, err
		}
		ok := 0
		for _, r := range m.Reads {
			if r.Status == "ok" {
				ok++
			}
		}
		switch {
		case m.Nack != "":
			u.say("not on this car")
		case m.Reachable:
			u.say(fmt.Sprintf("%d of %d read", ok, len(m.Reads)))
		default:
			u.say("no reply")
		}
		modules = append(modules, m)
		i++
		if m.Reachable || m.Nack != "" {
			streak = 0
		} else {
			streak++
		}
		if streak >= silentStreakLimit {
			u.say(fmt.Sprintf("%d modules in a row did not answer. The car may have gone to sleep.", streak))
			v, err := u.line("Wake it (press the brake or touch the screen), then press Enter to retry, or type s to skip: ")
			if err != nil {
				return nil, err
			}
			if strings.ToLower(v) != "s" {
				modules = modules[:len(modules)-streak]
				i -= streak
			}
			streak = 0
		}
	}
	return modules, nil
}

func connect(u *UI, d *DoIP) error {
	for {
		err := d.Connect()
		if err == nil {
			return nil
		}
		u.say(fmt.Sprintf("Could not connect to the car at %s: %v", d.ip, err))
		again, err := u.yes("Make sure the car is awake and the cable is in. Try again?", true)
		if err != nil {
			return err
		}
		if !again {
			return quit("could not connect")
		}
	}
}

func waitBetweenPasses(u *UI, seconds int) {
	u.say(fmt.Sprintf("Second pass in %d seconds. Stay in the car with the screen on.", seconds))
	end := time.Now().Add(time.Duration(seconds) * time.Second)
	for {
		remaining := time.Until(end)
		if remaining <= 0 {
			break
		}
		fmt.Fprintf(u.w, "\r  %d s remaining ", int((remaining+time.Second-time.Millisecond)/time.Second))
		if remaining > time.Second {
			remaining = time.Second
		}
		time.Sleep(remaining)
	}
	if seconds > 0 {
		u.say()
	}
}

func summary(u *UI, modules, second []Module, redacted int) {
	answered, configs, faults := 0, 0, 0
	for _, m := range modules {
		if m.Reachable {
			answered++
		}
		for _, r := range m.Reads {
			if r.Status == "ok" && (r.Label == "car_config" || r.Label == "ecarconfig" || r.Label == "build_list") {
				configs++
			}
		}
		if m.DTCs != nil && m.DTCs.Items != nil {
			for _, d := range *m.DTCs.Items {
				if s, err := strconv.ParseUint(d.Status, 16, 8); err == nil && s&0x2F != 0 {
					faults++
				}
			}
		}
	}
	u.say(fmt.Sprintf("%d of %d modules answered, %d configuration blocks read, "+
		"%d fault codes with a failed or pending status.", answered, len(modules), configs, faults))
	before := map[string]string{}
	for _, m := range modules {
		for _, r := range m.Reads {
			if r.Status == "ok" && r.Data != nil {
				before[m.Address+"/"+r.DID] = *r.Data
			}
		}
	}
	changed := 0
	for _, m := range second {
		for _, r := range m.Reads {
			if r.Status != "ok" || r.Data == nil {
				continue
			}
			if old, ok := before[m.Address+"/"+r.DID]; ok && old != *r.Data {
				changed++
			}
		}
	}
	u.say(fmt.Sprintf("%d values changed between the two passes.", changed))
	if redacted > 0 {
		u.say(fmt.Sprintf("%d responses contained identifying data and were removed.", redacted))
	}
}

// Run is the whole wizard. It returns the process exit code.
func Run(args []string, in io.Reader, out io.Writer, cat *Catalog) int {
	if cat == nil {
		cat = loadCatalog()
	}
	fs := flag.NewFlagSet("nordstar-capture", flag.ContinueOnError)
	fs.SetOutput(out)
	ip := fs.String("ip", "", "car IP address; skips the connection and discovery steps")
	ecuFilter := fs.String("ecus", "", "advanced: only read these module addresses, e.g. 1A01,1002")
	outDir := fs.String("out-dir", "", "advanced: write the file here instead of data/<model>/<year>/")
	passGap := fs.Int("pass-gap", passGapSeconds, "advanced: seconds to wait between the two read passes")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	ecus := cat.ECUs
	if *ecuFilter != "" {
		wanted := map[string]bool{}
		for _, a := range strings.Split(*ecuFilter, ",") {
			wanted[strings.ToUpper(strings.TrimSpace(a))] = true
		}
		ecus = nil
		for _, e := range cat.ECUs {
			if wanted[strings.ToUpper(e.Address)] {
				ecus = append(ecus, e)
			}
		}
	}
	u := &UI{r: bufio.NewReader(in), w: out}
	var d *DoIP
	defer func() {
		if d != nil {
			d.Close()
		}
	}()
	err := func() error {
		u.say("Nordstar capture " + version)
		u.say("This reads your car's module part numbers, configuration and fault codes.")
		u.say("It is read-only: it never changes settings or clears fault codes.")
		u.say("The VIN, serial numbers and factory record are never saved.")
		if err := u.pause(""); err != nil {
			return err
		}
		vehicle, slug, err := askVehicle(u, cat)
		if err != nil {
			return err
		}
		carIP, vin := *ip, ""
		if carIP == "" {
			if carIP, vin, err = findCar(u); err != nil {
				return err
			}
		}
		if !isLinkLocal(carIP) {
			u.say(fmt.Sprintf("Warning: %s is not a link-local (169.254.x.x) address. Make sure it is the car.", carIP))
		}
		u.heading(5, "Wake the car")
		if err := u.pause("Now sit in the driver's seat with the gear in P.\nWait until the center screen is on."); err != nil {
			return err
		}
		d = NewDoIP(carIP)
		if err := connect(u, d); err != nil {
			return err
		}
		if vin == "" {
			vin = identify(carIP, 3)
		}
		priv := &Private{VIN: vin}
		u.heading(6, "Read the car")
		u.say("The car is read twice, a few minutes apart, to tell settings from live values.")
		u.say("This takes about 10 minutes. Stay in the car.")
		first, err := capture(u, d, cat, ecus, priv, 1)
		if err != nil {
			return err
		}
		if priv.VIN == "" {
			return quit("the car did not report its VIN, so the file cannot be checked for it. " +
				"Please report this as a bug")
		}
		waitBetweenPasses(u, *passGap)
		answered := map[string]bool{}
		for _, m := range first {
			if m.Reachable {
				answered[m.Address] = true
			}
		}
		again := []ECU{}
		for _, e := range ecus {
			if answered[e.Address] {
				again = append(again, e)
			}
		}
		second, err := capture(u, d, cat, again, priv, 2)
		if err != nil {
			return err
		}
		u.heading(7, "Remove identifying data and save")
		all := append(append([]Module{}, first...), second...)
		redacted := scrub(all, priv)
		first, second = all[:len(first)], all[len(first):]
		if dropped := scrubAnswers(&vehicle, priv); len(dropped) > 0 {
			names := make([]string, len(dropped))
			for i, k := range dropped {
				names[i] = strings.ReplaceAll(k, "_", " ")
			}
			u.say("Removed from your answers because they contained the VIN or a serial number: " +
				strings.Join(names, ", ") + ".")
		}
		id, err := carID(priv.VIN)
		if err != nil {
			return err
		}
		doc := buildDocument(vehicle, id, [][]Module{first, second}, redacted)
		path, inRepo, err := writeDocument(doc, slug, priv, *outDir)
		if err != nil {
			return err
		}
		summary(u, first, second, redacted)
		u.say(fmt.Sprintf("Car ID: %s (the same for every capture of this car from this computer).", *id))
		u.say("Saved: " + path)
		if inRepo {
			u.say("Next: commit this file and open a pull request, or attach it to a Data submission issue.")
		} else {
			u.say(fmt.Sprintf("Next: attach this file to a Data submission issue, or add it to "+
				"data/%s/%d/ in the Nordstar repository.", slug, vehicle.ModelYear))
		}
		u.say("You can now unplug the adapter.")
		return nil
	}()
	if err != nil {
		u.say(fmt.Sprintf("\nStopped: %v. Nothing was saved.", err))
		return 1
	}
	return 0
}
