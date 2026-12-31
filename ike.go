package main

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"
)

// ============================================================================
// OWL IKE/IPSEC TABLES — exchange types, encryption/hash/DH/auth transforms,
// and weak-crypto predicates used by the OIKEScan fingerprinting engine.
// ============================================================================

var ikeExchangeTypes = map[int]string{
	1: "Base", 2: "Identity Protection (Main Mode)", 3: "Authentication Only",
	4: "Aggressive", 5: "Informational", 34: "IKE_SA_INIT", 35: "IKE_AUTH",
	36: "CREATE_CHILD_SA", 37: "INFORMATIONAL(v2)",
}

var ikeEncryptionAlgs = map[int]string{
	1: "DES-CBC", 2: "IDEA-CBC", 3: "Blowfish-CBC", 4: "RC5-R16-B64-CBC",
	5: "3DES-CBC", 6: "CAST-CBC", 7: "AES-CBC", 8: "CAMELLIA-CBC",
	12: "AES-CTR", 13: "AES-CCM-8", 14: "AES-CCM-12", 15: "AES-CCM-16",
	18: "AES-GCM-8", 19: "AES-GCM-12", 20: "AES-GCM-16", 23: "ChaCha20-Poly1305",
}

var ikeHashAlgs = map[int]string{
	1: "MD5", 2: "SHA1", 3: "Tiger", 4: "SHA2-256", 5: "SHA2-384", 6: "SHA2-512",
}

var ikeDHGroups = map[int]string{
	1: "MODP-768(weak)", 2: "MODP-1024(weak)", 5: "MODP-1536(weak)",
	14: "MODP-2048", 15: "MODP-3072", 16: "MODP-4096",
	19: "ECP-256", 20: "ECP-384", 21: "ECP-521",
	31: "Curve25519", 32: "Curve448",
}

var ikeAuthMethods = map[int]string{
	1: "PSK", 2: "DSS-Sig", 3: "RSA-Sig", 4: "RSA-Enc", 5: "RSA-Enc-Revised",
	9: "ECDSA-SHA256", 10: "ECDSA-SHA384", 11: "ECDSA-SHA512",
}

func ikeEncWeak(id int) bool {
	return id >= 1 && id <= 5
}

func ikeDHWeak(id int) bool {
	return id == 1 || id == 2 || id == 5
}

func ikeHashWeak(id int) bool {
	return id == 1 || id == 2
}

// ============================================================================
// OIKEScan DOMAIN ENGINE — IKE/IPsec VPN Scanner
// Build IKE phase-1 proposals, fingerprint VPN gateways from response patterns,
// enumerate transforms, detect aggressive mode and vendor IDs, grade crypto.
// Offline/demo mode uses synthetic fingerprints; live probe is optional.
// ============================================================================

type IKEProposal struct {
	Enc  int
	Hash int
	DH   int
	Auth int
	Life int // seconds
}

type VPNFingerprint struct {
	Target         string
	IKEv1          bool
	IKEv2          bool
	AggressiveMode bool
	VendorIDs      []string
	Proposals      []IKEProposal
	Banner         string
	NATTraversal   bool
	Fragmentation  bool
	TestedV1       bool // an answer to IKEv1 was waited for
	TestedV2       bool
	Offered        bool // the proposals come from a captured packet, not from a choice
	Score          float64
	Grade          string
}

var defaultProposals = []IKEProposal{
	{Enc: 20, Hash: 4, DH: 14, Auth: 1, Life: 28800}, // AES-GCM / SHA256 / MODP-2048 / PSK
	{Enc: 7, Hash: 4, DH: 14, Auth: 3, Life: 28800},  // AES-CBC / SHA256 / MODP-2048 / RSA
	{Enc: 7, Hash: 2, DH: 2, Auth: 1, Life: 28800},   // AES / SHA1 / MODP-1024 / PSK WEAK
	{Enc: 5, Hash: 1, DH: 2, Auth: 1, Life: 28800},   // 3DES / MD5 / MODP-1024 / PSK WEAK
	{Enc: 1, Hash: 1, DH: 1, Auth: 1, Life: 28800},   // DES / MD5 / MODP-768 / PSK CRITICAL
	{Enc: 23, Hash: 4, DH: 31, Auth: 1, Life: 28800}, // ChaCha20 / SHA256 / Curve25519 / PSK
	{Enc: 20, Hash: 6, DH: 20, Auth: 3, Life: 28800}, // AES-GCM / SHA512 / ECP-384 / RSA
}

func analyseFingerprint(fp VPNFingerprint) []Finding {
	var fs []Finding
	verb := "The gateway accepts "
	if fp.Offered {
		verb = "The captured packet holds "
	}
	if fp.AggressiveMode {
		fs = append(fs, Finding{ID: "IKE-AGGR", Title: "Aggressive Mode enabled", Severity: SevHigh,
			Score: sevWeight(SevHigh), Category: "ike", Subject: fp.Target,
			Description: "IKEv1 Aggressive Mode exposes identity and enables offline PSK cracking.",
			Evidence:    "exchange=Aggressive", ATTCK: []string{"T1557", "T1600"},
			Remediation: "Disable Aggressive Mode; use Main Mode or IKEv2."})
	}
	for _, p := range fp.Proposals {
		if ikeEncWeak(p.Enc) {
			fs = append(fs, Finding{ID: "IKE-ENC", Title: "Weak encryption: " + ikeEncryptionAlgs[p.Enc], Severity: SevHigh,
				Score: sevWeight(SevHigh), Category: "crypto", Subject: fp.Target,
				Description: verb + "a weak or deprecated cipher.",
				Evidence:    proposalString(p), ATTCK: []string{"T1600"},
				Remediation: "Disable DES/3DES/RC5; require AES-GCM or ChaCha20."})
		}
		if ikeDHWeak(p.DH) {
			fs = append(fs, Finding{ID: "IKE-DH", Title: "Weak DH group: " + ikeDHGroups[p.DH], Severity: SevHigh,
				Score: sevWeight(SevHigh), Category: "crypto", Subject: fp.Target,
				Description: verb + "a Diffie-Hellman group below 2048 bits.",
				Evidence:    ikeDHGroups[p.DH], ATTCK: []string{"T1600"},
				Remediation: "Require MODP-2048+ or elliptic-curve groups (19/20/31)."})
		}
		if ikeHashWeak(p.Hash) {
			fs = append(fs, Finding{ID: "IKE-HASH", Title: "Weak hash: " + ikeHashAlgs[p.Hash], Severity: SevMedium,
				Score: sevWeight(SevMedium), Category: "crypto", Subject: fp.Target,
				Description: verb + "MD5 or SHA1 for integrity and PRF.",
				Evidence:    ikeHashAlgs[p.Hash], Remediation: "Require SHA2-256 or better."})
		}
		if p.Auth == 1 && fp.AggressiveMode {
			fs = append(fs, Finding{ID: "IKE-PSK", Title: "PSK + Aggressive Mode", Severity: SevCritical,
				Score: sevWeight(SevCritical), Category: "auth", Subject: fp.Target,
				Description: "Pre-shared key with Aggressive Mode allows offline dictionary attacks.",
				ATTCK:       []string{"T1557", "T1110"}, Remediation: "Move to certificate auth or IKEv2."})
		}
	}
	for _, v := range fp.VendorIDs {
		fs = append(fs, Finding{ID: "IKE-VID", Title: "Vendor ID: " + vendorIDName(v), Severity: SevInfo,
			Score: sevWeight(SevInfo), Category: "fingerprint", Subject: fp.Target,
			Description: "Vendor ID payload observed.", Evidence: v})
	}
	if !fp.IKEv2 && fp.IKEv1 && fp.TestedV2 {
		fs = append(fs, Finding{ID: "IKE-V1ONLY", Title: "IKEv1 only (no IKEv2)", Severity: SevLow,
			Score: sevWeight(SevLow), Category: "protocol", Subject: fp.Target,
			Description: "Gateway speaks only IKEv1; prefer IKEv2 for modern crypto and EAP.",
			Remediation: "Enable IKEv2 alongside or instead of IKEv1."})
	}
	// the same weakness in several proposals is one finding
	once := map[string]bool{}
	kept := fs[:0]
	for _, f := range fs {
		if !once[f.ID+f.Title] {
			once[f.ID+f.Title] = true
			kept = append(kept, f)
		}
	}
	fs = kept
	if len(fp.Proposals) > 0 {
		var list []string
		for _, p := range fp.Proposals {
			if s := proposalString(p); !once[s] {
				once[s] = true
				list = append(list, s)
			}
		}
		what := "Accepted proposals"
		if fp.Offered {
			what = "Proposals in the packet"
		}
		fs = append(fs, Finding{ID: "IKE-PROP", Title: what, Severity: SevInfo, Score: sevWeight(SevInfo), Category: "crypto",
			Subject: fp.Target, Description: strings.Join(list, "; ")})
	}
	fp.Score = aggressivenessScore(fp)
	fp.Grade = riskGrade(fp.Score)
	if fp.Offered && len(fp.Proposals) == 0 && !fp.AggressiveMode {
		return fs // vendor IDs alone say nothing about the crypto
	}
	fs = append(fs, Finding{ID: "IKE-GRADE", Title: "VPN crypto posture " + fp.Grade, Severity: SevInfo,
		Score: 100 - fp.Score, Category: "scoring", Subject: fp.Target,
		Description: fmt.Sprintf("risk=%.0f/100 ikev1=%v ikev2=%v aggr=%s", fp.Score, fp.IKEv1, fp.IKEv2, aggrText(fp))})
	return fs
}

// aggrText: the probe sends Main Mode only, so it cannot say anything about
// Aggressive Mode; a captured packet can.
func aggrText(fp VPNFingerprint) string {
	if (fp.TestedV1 || fp.TestedV2) && !fp.AggressiveMode {
		return "not tested"
	}
	return fmt.Sprint(fp.AggressiveMode)
}

func demoFingerprint() VPNFingerprint {
	return VPNFingerprint{
		Target: "203.0.113.50:500", IKEv1: true, IKEv2: false, AggressiveMode: true, TestedV1: true, TestedV2: true,
		VendorIDs: []string{"12f5f28c457168a9702d9fe274cc0100", "afcad71368a1f1c96b8696fc77570100"},
		Proposals: defaultProposals[:5], Banner: "Cisco VPN Concentrator",
		NATTraversal: true, Fragmentation: false,
	}
}

func parseVendorIDsFromHex(hexstr string) []string {
	b, err := hexToBytes(hexstr)
	if err != nil || len(b) < 16 {
		return nil
	}
	var out []string
	for i := 0; i+16 <= len(b); i += 16 {
		out = append(out, hex.EncodeToString(b[i:i+16]))
	}
	return out
}

func proposalString(p IKEProposal) string {
	s := fmt.Sprintf("enc=%s hash=%s dh=%s", encName(p.Enc), hashName(p.Hash), dhName(p.DH))
	if p.Auth != 0 { // IKEv2 does not negotiate it
		s += " auth=" + authMethodName(p.Auth)
	}
	return s
}

func countWeakProposals(ps []IKEProposal) int {
	n := 0
	for _, p := range ps {
		if ikeEncWeak(p.Enc) || ikeDHWeak(p.DH) || ikeHashWeak(p.Hash) {
			n++
		}
	}
	return n
}

func aggressivenessScore(fp VPNFingerprint) float64 {
	s := 0.0
	if fp.AggressiveMode {
		s += 40
	}
	if fp.IKEv1 {
		s += 10
	}
	if !fp.IKEv2 && fp.TestedV2 {
		s += 10
	}
	s += float64(countWeakProposals(fp.Proposals)) * 8
	return clampF(s, 0, 100)
}

func vendorIDName(vid string) string {
	known := map[string]string{
		"4a131c81070358455c5728f20e95452f": "RFC 3947 NAT-T",
		"90cb80913ebb696e086381b5ec427b1f": "draft-ietf-ipsec-nat-t-ike-02",
		"4485152d18b6bbcd0be8a8469579ddcc": "draft-ietf-ipsec-nat-t-ike-00",
		"7d9419a65310ca6f2c179d9215529d56": "draft-ietf-ipsec-nat-t-ike-03",
		"afcad71368a1f1c96b8696fc77570100": "Dead Peer Detection",
		"12f5f28c457168a9702d9fe274cc0100": "Cisco Unity",
		"09002689dfd6b712":                 "XAUTH",
		"882fe56d6fd20dbc2251613b2ebe5beb": "strongSwan",
		"4048b7d56ebce88525e7de7f00d6c2d3": "IKE Fragmentation",
	}
	if n, ok := known[strings.ToLower(vid)]; ok {
		return n
	}
	return "unknown-vendor-id"
}

func renderProposalTable(ps []IKEProposal) {
	var rows [][]string
	for i, p := range ps {
		weak := ""
		if ikeEncWeak(p.Enc) || ikeDHWeak(p.DH) || ikeHashWeak(p.Hash) {
			weak = "WEAK"
		}
		rows = append(rows, []string{fmt.Sprintf("%d", i+1), ikeEncryptionAlgs[p.Enc], ikeHashAlgs[p.Hash], ikeDHGroups[p.DH], ikeAuthMethods[p.Auth], weak})
	}
	table([]string{"#", "ENC", "HASH", "DH", "AUTH", "FLAG"}, rows)
}

// transformEnum returns the cartesian product of enc×hash×dh×auth for lab enum.
func transformEnum(encs, hashes, dhs, auths []int) []IKEProposal {
	var out []IKEProposal
	for _, e := range encs {
		for _, h := range hashes {
			for _, d := range dhs {
				for _, a := range auths {
					out = append(out, IKEProposal{Enc: e, Hash: h, DH: d, Auth: a, Life: 28800})
				}
			}
		}
	}
	return out
}

func defaultEnumSet() []IKEProposal {
	return transformEnum(
		[]int{1, 5, 7, 20, 23},
		[]int{1, 2, 4, 6},
		[]int{1, 2, 14, 19, 31},
		[]int{1, 3},
	)
}

func filterSecure(ps []IKEProposal) []IKEProposal {
	var out []IKEProposal
	for _, p := range ps {
		if !ikeEncWeak(p.Enc) && !ikeDHWeak(p.DH) && !ikeHashWeak(p.Hash) {
			out = append(out, p)
		}
	}
	return out
}

func filterWeak(ps []IKEProposal) []IKEProposal {
	var out []IKEProposal
	for _, p := range ps {
		if ikeEncWeak(p.Enc) || ikeDHWeak(p.DH) || ikeHashWeak(p.Hash) {
			out = append(out, p)
		}
	}
	return out
}

func ikeExchangeName(n int) string {
	if s, ok := ikeExchangeTypes[n]; ok {
		return s
	}
	return fmt.Sprintf("exchange-%d", n)
}

func recommendVPNConfig() string {
	var b strings.Builder
	b.WriteString("# Recommended IKEv2 proposal (modern)\n")
	b.WriteString("encryption = aes256gcm16, chacha20poly1305\n")
	b.WriteString("integrity  = (AEAD — none needed)\n")
	b.WriteString("prf        = prfsha256, prfsha384\n")
	b.WriteString("dh_group   = curve25519, ecp384, modp2048\n")
	b.WriteString("auth       = pubkey (RSA/ECDSA) or eap-mschapv2\n")
	b.WriteString("ikev1      = no\n")
	b.WriteString("aggressive = no\n")
	return b.String()
}

func parseProposalSpec(spec string) ([]IKEProposal, error) {
	// enc:hash:dh:auth,enc:hash:dh:auth
	var out []IKEProposal
	for _, tok := range strings.Split(spec, ",") {
		p := strings.Split(strings.TrimSpace(tok), ":")
		if len(p) != 4 {
			return nil, fmt.Errorf("bad proposal token %q", tok)
		}
		out = append(out, IKEProposal{Enc: atoiSafe(p[0]), Hash: atoiSafe(p[1]), DH: atoiSafe(p[2]), Auth: atoiSafe(p[3]), Life: 28800})
	}
	return out, nil
}

func fingerprintFromProposals(target string, ps []IKEProposal, aggr bool) VPNFingerprint {
	return VPNFingerprint{Target: target, IKEv1: true, IKEv2: !aggr, AggressiveMode: aggr, TestedV1: true, TestedV2: true, Proposals: ps}
}

func cryptoScore(ps []IKEProposal) float64 {
	if len(ps) == 0 {
		return 0
	}
	weak := float64(countWeakProposals(ps))
	return clampF(100-weak/float64(len(ps))*100, 0, 100)
}

func renderTransformCatalogue() string {
	var b strings.Builder
	b.WriteString("  Encryption algorithms:\n")
	for id := 1; id <= 23; id++ {
		if n, ok := ikeEncryptionAlgs[id]; ok {
			flag := ""
			if ikeEncWeak(id) {
				flag = " [WEAK]"
			}
			fmt.Fprintf(&b, "    %2d  %s%s\n", id, n, flag)
		}
	}
	b.WriteString("  Hash/PRF:\n")
	for id := 1; id <= 6; id++ {
		if n, ok := ikeHashAlgs[id]; ok {
			flag := ""
			if ikeHashWeak(id) {
				flag = " [WEAK]"
			}
			fmt.Fprintf(&b, "    %2d  %s%s\n", id, n, flag)
		}
	}
	b.WriteString("  DH Groups:\n")
	for _, id := range []int{1, 2, 5, 14, 15, 16, 19, 20, 21, 31, 32} {
		if n, ok := ikeDHGroups[id]; ok {
			flag := ""
			if ikeDHWeak(id) {
				flag = " [WEAK]"
			}
			fmt.Fprintf(&b, "    %2d  %s%s\n", id, n, flag)
		}
	}
	return b.String()
}

func authMethodName(id int) string {
	if s, ok := ikeAuthMethods[id]; ok {
		return s
	}
	return fmt.Sprintf("auth-%d", id)
}

func encName(id int) string {
	if s, ok := ikeEncryptionAlgs[id]; ok {
		return s
	}
	return fmt.Sprintf("enc-%d", id)
}

func hashName(id int) string {
	if s, ok := ikeHashAlgs[id]; ok {
		return s
	}
	return fmt.Sprintf("hash-%d", id)
}

func dhName(id int) string {
	if s, ok := ikeDHGroups[id]; ok {
		return s
	}
	return fmt.Sprintf("dh-%d", id)
}

func summariseFP(fp VPNFingerprint) string {
	return fmt.Sprintf("%s ikev1=%v ikev2=%v aggr=%v proposals=%d vids=%d risk=%.0f grade=%s",
		fp.Target, fp.IKEv1, fp.IKEv2, fp.AggressiveMode, len(fp.Proposals), len(fp.VendorIDs),
		aggressivenessScore(fp), riskGrade(aggressivenessScore(fp)))
}

func isModernProposal(p IKEProposal) bool {
	modernEnc := map[int]bool{18: true, 19: true, 20: true, 23: true}
	modernDH := map[int]bool{14: true, 15: true, 16: true, 19: true, 20: true, 21: true, 31: true, 32: true}
	modernHash := map[int]bool{4: true, 5: true, 6: true}
	return modernEnc[p.Enc] && modernDH[p.DH] && (modernHash[p.Hash] || modernEnc[p.Enc])
}

func countModern(ps []IKEProposal) int {
	n := 0
	for _, p := range ps {
		if isModernProposal(p) {
			n++
		}
	}
	return n
}

func ikeHeaderExplain(b []byte) string {
	if len(b) < 28 {
		return "short IKE header"
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "SPI-I=%s SPI-R=%s next=%d ver=0x%02x exchange=%s flags=0x%02x len=%d",
		hex.EncodeToString(b[0:8]), hex.EncodeToString(b[8:16]), b[16], b[17],
		ikeExchangeName(int(b[18])), b[19], binary.BigEndian.Uint32(b[24:28]))
	return sb.String()
}

func payloadTypeName(n int) string {
	m := map[int]string{0: "NONE", 1: "SA", 2: "Proposal", 3: "Transform", 4: "KE", 5: "ID",
		8: "Hash", 9: "SIG", 10: "Nonce", 11: "Notify", 12: "Delete", 13: "VendorID"}
	if s, ok := m[n]; ok {
		return s
	}
	return fmt.Sprintf("payload-%d", n)
}

func notifyTypeName(n int) string {
	m := map[int]string{1: "INVALID-PAYLOAD", 14: "NO-PROPOSAL-CHOSEN", 36136: "NAT-D", 16384: "INITIAL-CONTACT"}
	if s, ok := m[n]; ok {
		return s
	}
	return fmt.Sprintf("notify-%d", n)
}

func gradeVPN(fp VPNFingerprint) string {
	return riskGrade(aggressivenessScore(fp))
}

func listSecureProposals() []string {
	var out []string
	for _, p := range filterSecure(defaultProposals) {
		out = append(out, proposalString(p))
	}
	return out
}

func listWeakProposals() []string {
	var out []string
	for _, p := range filterWeak(defaultProposals) {
		out = append(out, proposalString(p))
	}
	return out
}

func vpnRiskSummary(fp VPNFingerprint) Finding {
	return Finding{ID: "IKE-SUM", Title: "VPN risk summary", Severity: SevInfo,
		Score: aggressivenessScore(fp), Category: "scoring", Subject: fp.Target,
		Description: summariseFP(fp)}
}

func ikePortFor(natt bool) int {
	if natt {
		return 4500
	}
	return 500
}
