package main

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math/rand"
	"net"
	"strings"
	"time"
)

// ============================================================================
// IKE ON THE WIRE — RFC 2408/2409 (IKEv1 Main Mode) and RFC 7296 (IKE_SA_INIT):
// building the first packet and reading what a gateway answers.
// ============================================================================

// ikeMessage is what one IKE packet says in clear text.
type ikeMessage struct {
	Major     int
	Exchange  int
	Proposals []IKEProposal
	VendorIDs []string
	Notify    []int
	Encrypted bool
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

func ikePayload(next int, body []byte) []byte {
	out := []byte{byte(next), 0, 0, 0}
	binary.BigEndian.PutUint16(out[2:], uint16(len(body)+4))
	return append(out, body...)
}

func ikeHeader(first, version, exchange, flags, bodyLen int) []byte {
	h := append(randomBytes(8), make([]byte, 20)...)
	h[16], h[17], h[18], h[19] = byte(first), byte(version), byte(exchange), byte(flags)
	binary.BigEndian.PutUint32(h[24:], uint32(28+bodyLen))
	return h
}

// ikeAttr is one attribute in the short form (type and 16-bit value).
func ikeAttr(kind, value int) []byte {
	return []byte{0x80, byte(kind), byte(value >> 8), byte(value)}
}

// buildIKEPacket is the first Main Mode packet: a header and an SA payload with
// one ISAKMP proposal that holds the given transforms.
func buildIKEPacket(exchange int, proposals []IKEProposal) []byte {
	var transforms [][]byte
	for _, p := range proposals {
		keys := []int{0}
		if p.Enc == 7 { // AES needs its key length; ask for both common ones
			keys = []int{256, 128}
		}
		for _, k := range keys {
			t := []byte{byte(len(transforms) + 1), 1, 0, 0}
			t = append(t, ikeAttr(1, p.Enc)...)
			if k > 0 {
				t = append(t, ikeAttr(14, k)...)
			}
			t = append(t, ikeAttr(2, p.Hash)...)
			t = append(t, ikeAttr(3, p.Auth)...)
			t = append(t, ikeAttr(4, p.DH)...)
			t = append(t, ikeAttr(11, 1)...)
			t = append(t, 0, 12, 0, 4, byte(p.Life>>24), byte(p.Life>>16), byte(p.Life>>8), byte(p.Life))
			transforms = append(transforms, t)
		}
	}
	prop := []byte{1, 1, 0, byte(len(transforms))}
	for i, t := range transforms {
		next := 3
		if i == len(transforms)-1 {
			next = 0
		}
		prop = append(prop, ikePayload(next, t)...)
	}
	sa := append([]byte{0, 0, 0, 1, 0, 0, 0, 1}, ikePayload(0, prop)...) // DOI IPsec, identity only
	body := ikePayload(0, sa)
	return append(ikeHeader(1, 0x10, exchange, 0, len(body)), body...)
}

// buildSAInit is the first IKEv2 packet: AES-256, SHA2-256, MODP-2048.
func buildSAInit() []byte {
	var ts []byte
	for i, t := range [][]byte{{1, 0, 0, 12, 0x80, 14, 1, 0}, {2, 0, 0, 5}, {3, 0, 0, 12}, {4, 0, 0, 14}} {
		next := 3
		if i == 3 {
			next = 0
		}
		ts = append(ts, ikePayload(next, t)...)
	}
	sa := ikePayload(34, ikePayload(0, append([]byte{1, 1, 0, 4}, ts...)))
	pub := randomBytes(256)
	pub[0] = 0x7f // below the prime of the group
	ke := ikePayload(40, append([]byte{0, 14, 0, 0}, pub...))
	body := append(append(sa, ke...), ikePayload(0, randomBytes(32))...)
	return append(ikeHeader(33, 0x20, 34, 0x08, len(body)), body...)
}

// IKEv2 numbers its algorithms differently; the tables of this tool use the
// IKEv1 numbers.
var ikev2Enc = map[int]int{2: 1, 3: 5, 5: 2, 6: 6, 7: 3, 12: 7, 13: 12, 14: 13, 15: 14, 16: 15, 18: 18, 19: 19, 20: 20, 23: 8, 28: 23}
var ikev2Prf = map[int]int{1: 1, 2: 2, 5: 4, 6: 5, 7: 6}

// parseSA1 reads the transforms of an IKEv1 SA payload.
func parseSA1(b []byte) []IKEProposal {
	var out []IKEProposal
	if len(b) < 8 {
		return nil
	}
	for b = b[8:]; len(b) >= 8; {
		size := int(binary.BigEndian.Uint16(b[2:]))
		if size < 8 || size > len(b) || 8+int(b[6]) > size {
			break
		}
		for t := b[8+int(b[6]) : size]; len(t) >= 8; {
			n := int(binary.BigEndian.Uint16(t[2:]))
			if n < 8 || n > len(t) {
				break
			}
			p := IKEProposal{}
			for a := t[8:n]; len(a) >= 4; {
				kind, val := int(binary.BigEndian.Uint16(a)&0x7fff), int(binary.BigEndian.Uint16(a[2:]))
				if a[0]&0x80 == 0 { // long form: val is the length
					if 4+val > len(a) {
						break
					}
					if kind == 12 && val == 4 {
						p.Life = int(binary.BigEndian.Uint32(a[4:]))
					}
					a = a[4+val:]
					continue
				}
				switch kind {
				case 1:
					p.Enc = val
				case 2:
					p.Hash = val
				case 3:
					p.Auth = val
				case 4:
					p.DH = val
				case 12:
					p.Life = val
				}
				a = a[4:]
			}
			if p.Enc != 0 {
				out = append(out, p)
			}
			t = t[n:]
		}
		b = b[size:]
	}
	return out
}

// parseSA2 reads an IKEv2 SA payload: every combination of a proposal.
func parseSA2(b []byte) []IKEProposal {
	var out []IKEProposal
	for len(b) >= 8 {
		size := int(binary.BigEndian.Uint16(b[2:]))
		if size < 8 || size > len(b) || 8+int(b[6]) > size {
			break
		}
		var encs, prfs, groups []int
		for t := b[8+int(b[6]) : size]; len(t) >= 8; {
			n := int(binary.BigEndian.Uint16(t[2:]))
			if n < 8 || n > len(t) {
				break
			}
			id := int(binary.BigEndian.Uint16(t[6:]))
			switch t[4] {
			case 1:
				encs = append(encs, ikev2Enc[id])
			case 2:
				prfs = append(prfs, ikev2Prf[id])
			case 4:
				groups = append(groups, id)
			}
			t = t[n:]
		}
		if len(prfs) == 0 {
			prfs = []int{0}
		}
		if len(groups) == 0 {
			groups = []int{0}
		}
		out = append(out, transformEnum(encs, prfs, groups, []int{0})...)
		b = b[size:]
	}
	return out
}

// parseIKE reads an IKE packet up to the first encrypted payload.
func parseIKE(b []byte) (ikeMessage, error) {
	var m ikeMessage
	if len(b) > 32 && binary.BigEndian.Uint32(b) == 0 { // NAT-T: non-ESP marker
		b = b[4:]
	}
	if len(b) < 28 || b[17]>>4 != 1 && b[17]>>4 != 2 {
		return m, fmt.Errorf("not an IKE packet")
	}
	total := int(binary.BigEndian.Uint32(b[24:]))
	if total < 28 || total > len(b) {
		return m, fmt.Errorf("not an IKE packet: length %d of %d bytes", total, len(b))
	}
	m.Major, m.Exchange = int(b[17]>>4), int(b[18])
	if m.Major == 1 && b[19]&1 != 0 {
		m.Encrypted = true
		return m, nil
	}
	next := int(b[16])
	for b = b[28:total]; next != 0; {
		if m.Major == 2 && (next == 46 || next == 53) {
			m.Encrypted = true
			break
		}
		if len(b) < 4 {
			return m, fmt.Errorf("damaged IKE packet: payload %d is cut off", next)
		}
		size := int(binary.BigEndian.Uint16(b[2:]))
		if size < 4 || size > len(b) {
			return m, fmt.Errorf("damaged IKE packet: payload %d has length %d", next, size)
		}
		body := b[4:size]
		switch {
		case m.Major == 1 && next == 1:
			m.Proposals = append(m.Proposals, parseSA1(body)...)
		case m.Major == 2 && next == 33:
			m.Proposals = append(m.Proposals, parseSA2(body)...)
		case next == 13 && m.Major == 1, next == 43 && m.Major == 2:
			m.VendorIDs = append(m.VendorIDs, hex.EncodeToString(body))
		case next == 11 && m.Major == 1 && len(body) >= 8:
			m.Notify = append(m.Notify, int(binary.BigEndian.Uint16(body[6:])))
		case next == 41 && m.Major == 2 && len(body) >= 4:
			m.Notify = append(m.Notify, int(binary.BigEndian.Uint16(body[2:])))
		}
		next, b = int(b[0]), b[size:]
	}
	return m, nil
}

// readHex accepts a captured IKE packet or, as before, bare vendor IDs of 16
// bytes each.
func readHex(blob string) (VPNFingerprint, error) {
	fp := VPNFingerprint{Target: "hex"}
	b, err := hexToBytes(blob)
	if err != nil {
		return fp, fmt.Errorf("not a hex blob: %v", err)
	}
	m, err := parseIKE(b)
	if err == nil {
		fp.IKEv1, fp.IKEv2 = m.Major == 1, m.Major == 2
		fp.AggressiveMode = m.Major == 1 && m.Exchange == 4
		fp.Proposals, fp.VendorIDs, fp.Offered = m.Proposals, m.VendorIDs, true
		fp.Banner = fmt.Sprintf("IKEv%d %s, %d bytes", m.Major, ikeExchangeName(m.Exchange), len(b))
		return fp, nil
	}
	if strings.HasPrefix(err.Error(), "damaged") {
		return fp, err
	}
	if len(b) >= 16 && len(b)%16 == 0 || len(b) == 8 {
		fp.Offered = true
		fp.VendorIDs = parseVendorIDsFromHex(blob)
		if len(b) == 8 {
			fp.VendorIDs = []string{hex.EncodeToString(b)}
		}
		fp.Banner = "vendor IDs only"
		return fp, nil
	}
	return fp, fmt.Errorf("%v, and vendor IDs have 16 bytes each (got %d)", err, len(b))
}

// probeSet holds the Main Mode proposals that --probe asks for, one by one.
var probeSet = []IKEProposal{
	{Enc: 7, Hash: 4, DH: 14, Auth: 1, Life: 28800}, {Enc: 7, Hash: 4, DH: 14, Auth: 3, Life: 28800},
	{Enc: 7, Hash: 2, DH: 2, Auth: 1, Life: 28800}, {Enc: 5, Hash: 2, DH: 2, Auth: 1, Life: 28800},
	{Enc: 5, Hash: 1, DH: 2, Auth: 1, Life: 28800}, {Enc: 1, Hash: 1, DH: 1, Auth: 1, Life: 28800},
}

// askIKE sends one packet and returns the answer that belongs to it.
func askIKE(host string, pkt []byte, timeout time.Duration) (ikeMessage, error) {
	var m ikeMessage
	conn, err := net.DialTimeout("udp", host, timeout)
	if err != nil {
		return m, err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write(pkt); err != nil {
		return m, err
	}
	buf := make([]byte, 65535)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return m, err
		}
		if n >= 28 && bytes.Equal(buf[:8], pkt[:8]) {
			return parseIKE(buf[:n])
		}
	}
}

// liveProbe asks the gateway for each proposal of probeSet in IKEv1 Main Mode
// and once for IKEv2. Only what the gateway chose is reported.
func liveProbe(target string, timeout time.Duration) (VPNFingerprint, error) {
	fp := VPNFingerprint{Target: target, TestedV1: true, TestedV2: true}
	host := target
	if _, _, err := net.SplitHostPort(host); err != nil {
		host = net.JoinHostPort(strings.Trim(host, "[]"), "500")
	}
	if _, err := net.ResolveUDPAddr("udp", host); err != nil {
		return fp, err
	}
	seen := map[string]bool{}
	answers := 0
	var last error
	note := func(m ikeMessage, err error) bool {
		if err != nil {
			last = err
			return false
		}
		answers++
		for _, v := range m.VendorIDs {
			if !seen[v] {
				seen[v] = true
				fp.VendorIDs = append(fp.VendorIDs, v)
			}
		}
		return true
	}
	if m, err := askIKE(host, buildSAInit(), timeout); note(m, err) && m.Major == 2 {
		fp.IKEv2 = true
		fp.Proposals = append(fp.Proposals, m.Proposals...)
	}
	silent := 0
	for _, p := range probeSet {
		m, err := askIKE(host, buildIKEPacket(2, []IKEProposal{p}), timeout)
		if !note(m, err) {
			if silent++; silent == 2 && !fp.IKEv1 { // nobody speaks IKEv1 there
				break
			}
			continue
		}
		if m.Major == 1 && m.Exchange == 2 && len(m.Proposals) > 0 {
			fp.IKEv1 = true
			fp.Proposals = append(fp.Proposals, m.Proposals...)
		} else if m.Major == 1 {
			fp.IKEv1 = true // it refused the proposal, but it speaks IKEv1
		}
	}
	if answers == 0 {
		return fp, fmt.Errorf("no IKE answer from %s (%v)", host, last)
	}
	fp.Banner = fmt.Sprintf("%d answers", answers)
	return fp, nil
}
