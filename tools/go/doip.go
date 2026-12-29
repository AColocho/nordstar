// Nordstar capture wizard. Licensed under GPL-3.0, see LICENSE.
package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"
)

const (
	testerAddress    = 0x0E80 // The only tester address the car is reported to accept.
	discoverySeconds = 90
	maxMessage       = 1 << 20 // largest DoIP message accepted
	pendingLimit     = 6       // a request may take at most this many reply timeouts in total
)

func port() int {
	if v := os.Getenv("NORDSTAR_PORT"); v != "" {
		if p, err := strconv.Atoi(v); err == nil {
			return p
		}
	}
	return 13400
}

func replyTimeout() time.Duration {
	if v := os.Getenv("NORDSTAR_TIMEOUT"); v != "" {
		if f, err := strconv.ParseFloat(v, 64); err == nil {
			return time.Duration(f * float64(time.Second))
		}
	}
	return 5 * time.Second
}

func connectTimeout() time.Duration {
	if t := replyTimeout(); t > 3*time.Second {
		return t
	}
	return 3 * time.Second
}

func frame(kind uint16, payload []byte) []byte {
	b := make([]byte, 8+len(payload))
	b[0], b[1] = 0x02, 0xFD
	binary.BigEndian.PutUint16(b[2:], kind)
	binary.BigEndian.PutUint32(b[4:], uint32(len(payload)))
	copy(b[8:], payload)
	return b
}

func isPending(r []byte) bool { return len(r) == 3 && r[0] == 0x7F && r[2] == 0x78 }

// matches reports whether reply answers this request; a late reply to an
// earlier request does not.
func matches(uds, reply []byte) bool {
	if len(reply) >= 2 && reply[0] == 0x7F {
		return reply[1] == uds[0]
	}
	echo := 1 // the sub-function
	if uds[0] == 0x22 {
		echo = 2 // the DID
	}
	return len(reply) > echo && len(uds) > echo && reply[0] == uds[0]+0x40 &&
		bytes.Equal(reply[1:1+echo], uds[1:1+echo])
}

var (
	errTimeout = errors.New("timeout")
	errPartial = errors.New("the car stopped in the middle of a message")
)

// DoIP is a minimal DoIP client: one TCP connection, any target module.
type DoIP struct {
	ip     string
	tester uint16
	conn   net.Conn
}

func NewDoIP(ip string) *DoIP { return &DoIP{ip: ip, tester: testerAddress} }

func (d *DoIP) Connect() error {
	d.Close()
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(d.ip, strconv.Itoa(port())), connectTimeout())
	if err != nil {
		return err
	}
	d.conn = conn
	p := make([]byte, 7) // tester address, activation type 0x00, 4 reserved bytes
	binary.BigEndian.PutUint16(p, d.tester)
	if _, err := conn.Write(frame(0x0005, p)); err != nil {
		return err
	}
	deadline := time.Now().Add(connectTimeout())
	for {
		kind, payload, err := d.read(deadline)
		if err != nil {
			return err
		}
		if kind == 0x0006 {
			if len(payload) > 4 && payload[4] == 0x10 {
				return nil
			}
			code := "none"
			if len(payload) > 4 {
				code = fmt.Sprintf("0x%x", payload[4])
			}
			return fmt.Errorf("the car refused the connection (routing activation code %s)", code)
		}
	}
}

func (d *DoIP) Close() {
	if d.conn != nil {
		d.conn.Close()
		d.conn = nil
	}
}

func (d *DoIP) read(deadline time.Time) (uint16, []byte, error) {
	for {
		d.conn.SetReadDeadline(deadline)
		h := make([]byte, 8)
		if got, err := io.ReadFull(d.conn, h); err != nil {
			if err = wrapTimeout(err); err == errTimeout && got > 0 {
				err = errPartial // part of a message was consumed: the stream can no longer be trusted
			}
			return 0, nil, err
		}
		if h[0]^h[1] != 0xFF {
			return 0, nil, errors.New("invalid DoIP header")
		}
		kind, n := binary.BigEndian.Uint16(h[2:]), binary.BigEndian.Uint32(h[4:])
		if n > maxMessage {
			return 0, nil, errors.New("DoIP message too large")
		}
		payload := make([]byte, n)
		if _, err := io.ReadFull(d.conn, payload); err != nil {
			if err = wrapTimeout(err); err == errTimeout {
				err = errPartial
			}
			return 0, nil, err
		}
		if kind == 0x0007 { // alive check: answer and keep reading
			p := make([]byte, 2)
			binary.BigEndian.PutUint16(p, d.tester)
			d.conn.Write(frame(0x0008, p))
			continue
		}
		return kind, payload, nil
	}
}

func wrapTimeout(err error) error {
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return errTimeout
	}
	return err
}

// Request sends one UDS request. It returns the last reply (nil if nothing
// answered) and the DoIP NACK code, or -1 if there was none.
func (d *DoIP) Request(target uint16, uds []byte) ([]byte, int, error) {
	if d.conn == nil {
		return nil, -1, errors.New("not connected")
	}
	p := make([]byte, 4+len(uds))
	binary.BigEndian.PutUint16(p, d.tester)
	binary.BigEndian.PutUint16(p[2:], target)
	copy(p[4:], uds)
	if _, err := d.conn.Write(frame(0x8001, p)); err != nil {
		return nil, -1, err
	}
	var reply []byte
	limit := time.Now().Add(pendingLimit * replyTimeout())
	deadline := time.Now().Add(replyTimeout())
	for {
		kind, payload, err := d.read(deadline)
		if err == errTimeout {
			return reply, -1, nil
		}
		if err != nil {
			return reply, -1, err
		}
		if len(payload) < 4 {
			continue
		}
		src, dst := binary.BigEndian.Uint16(payload), binary.BigEndian.Uint16(payload[2:])
		if src != target || dst != d.tester {
			continue
		}
		switch kind {
		case 0x8003:
			code := 0
			if len(payload) > 4 {
				code = int(payload[4])
			}
			return reply, code, nil
		case 0x8001:
			if !matches(uds, payload[4:]) {
				continue
			}
			reply = append([]byte{}, payload[4:]...)
			if !isPending(reply) {
				return reply, -1, nil
			}
			if deadline = time.Now().Add(replyTimeout()); deadline.After(limit) {
				deadline = limit
			}
		}
	}
}

func validVIN(vin string) string {
	if len(vin) == 17 && vinShaped.MatchString(vin) && looksLikeVIN(vin) {
		return vin
	}
	return ""
}

// parseAnnouncement returns the logical address and VIN from a DoIP vehicle
// announcement. The VIN is "" if the car has none configured; it stays in memory.
func parseAnnouncement(p []byte) (uint16, string, bool) {
	if len(p) < 8 {
		return 0, "", false
	}
	n := binary.BigEndian.Uint32(p[4:])
	if p[0]^p[1] != 0xFF || binary.BigEndian.Uint16(p[2:]) != 0x0004 ||
		int(n) != len(p)-8 || (n != 32 && n != 33) {
		return 0, "", false
	}
	return binary.BigEndian.Uint16(p[25:27]), validVIN(string(p[8:25])), true
}

func isLinkLocal(ip string) bool { return strings.HasPrefix(ip, "169.254.") }

// discover waits for the car to announce itself, and asks every few seconds.
// It returns the car's IP and VIN.
func discover(seconds int) (string, string, error) {
	lc := net.ListenConfig{Control: setSocketOptions}
	pc, err := lc.ListenPacket(context.Background(), "udp4", fmt.Sprintf(":%d", port()))
	if err != nil {
		return "", "", err
	}
	defer pc.Close()
	probe := &net.UDPAddr{IP: net.IPv4(169, 254, 255, 255), Port: port()}
	end := time.Now().Add(time.Duration(seconds) * time.Second)
	var nextProbe time.Time
	buf := make([]byte, 65535)
	for time.Now().Before(end) {
		if !time.Now().Before(nextProbe) {
			// DoIP vehicle identification request, a read-only discovery message.
			pc.WriteTo(frame(0x0001, nil), probe)
			nextProbe = time.Now().Add(3 * time.Second)
		}
		pc.SetReadDeadline(time.Now().Add(time.Second))
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			continue
		}
		_, vin, ok := parseAnnouncement(buf[:n])
		if udp, isUDP := addr.(*net.UDPAddr); ok && isUDP && isLinkLocal(udp.IP.String()) {
			return udp.IP.String(), vin, nil // only the car's own cable network
		}
	}
	return "", "", nil
}

// identify asks a car at a known IP for its announcement and returns its VIN
// (kept in memory), or "".
func identify(ip string, seconds int) string {
	conn, err := net.ListenPacket("udp4", ":0")
	if err != nil {
		return ""
	}
	defer conn.Close()
	to := &net.UDPAddr{IP: net.ParseIP(ip), Port: port()}
	if to.IP == nil {
		return ""
	}
	buf := make([]byte, 65535)
	end := time.Now().Add(time.Duration(seconds) * time.Second)
	for time.Now().Before(end) {
		if _, err := conn.WriteTo(frame(0x0001, nil), to); err != nil {
			return ""
		}
		conn.SetReadDeadline(time.Now().Add(time.Second))
		n, addr, err := conn.ReadFrom(buf)
		if err != nil {
			continue
		}
		_, vin, ok := parseAnnouncement(buf[:n])
		if udp, isUDP := addr.(*net.UDPAddr); ok && isUDP && udp.IP.Equal(to.IP) {
			return vin
		}
	}
	return ""
}

// linkLocalSource reports which local address the OS would use to reach the
// car. It sends nothing.
func linkLocalSource() string {
	c, err := net.Dial("udp4", fmt.Sprintf("169.254.1.1:%d", port()))
	if err != nil {
		return ""
	}
	defer c.Close()
	if a, ok := c.LocalAddr().(*net.UDPAddr); ok {
		return a.IP.String()
	}
	return ""
}

func networkAdvice() []string {
	switch runtime.GOOS {
	case "darwin":
		return []string{
			"Turn off Internet Sharing (System Settings > General > Sharing).",
			"Set the Ethernet adapter to DHCP (System Settings > Network > your adapter > Details > TCP/IP).",
			"Turn off Wi-Fi while capturing, or route link-local traffic to the adapter:",
			"  sudo route add -net 169.254.0.0/16 -interface <adapter, e.g. en7>",
			"Wait about 30 seconds after plugging in for a 169.254.x.x address.",
		}
	case "windows":
		return []string{
			"Set the Ethernet adapter to 'Obtain an IP address automatically'.",
			"Turn off Wi-Fi while capturing.",
			"Wait about 30 seconds after plugging in for a 169.254.x.x address.",
		}
	}
	return []string{
		"Give the Ethernet adapter a link-local address, e.g. with NetworkManager:",
		"  nmcli connection modify <connection> ipv4.method link-local",
		"Turn off Wi-Fi while capturing.",
	}
}
