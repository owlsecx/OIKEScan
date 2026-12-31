package main

import (
	"encoding/json"
	"fmt"
	"strings"
)

// ---------------------------------------------------------------------------
//  Self-test (--selftest): exercise the analysis engine on known vectors.
// ---------------------------------------------------------------------------

func runSelfTest() int {
	pass, fail := 0, 0
	check := func(name string, ok bool) {
		if ok {
			pass++
			fmt.Println("  " + col("[✔] ", GRN+B) + col(name, W))
		} else {
			fail++
			fmt.Println("  " + col("[✘] ", R+B) + col(name, R))
		}
	}

	// 1: demo fingerprint shape
	fp := demoFingerprint()
	check("demo fingerprint: Aggressive+IKEv1", fp.AggressiveMode && fp.IKEv1 && !fp.IKEv2)

	// 2-5: analysis findings
	fs := analyseFingerprint(fp)
	ids := map[string]bool{}
	for _, f := range fs {
		ids[f.ID] = true
	}
	check("flags Aggressive Mode (IKE-AGGR)", ids["IKE-AGGR"])
	check("flags PSK+Aggressive CRITICAL (IKE-PSK)", ids["IKE-PSK"])
	check("flags weak crypto (ENC/DH/HASH)", ids["IKE-ENC"] || ids["IKE-DH"] || ids["IKE-HASH"])
	check("emits posture grade (IKE-GRADE)", ids["IKE-GRADE"])

	// 6: PSK+Aggressive is the top severity
	top := ""
	topRank := -1
	for _, f := range fs {
		if sevRank(f.Severity) > topRank {
			topRank = sevRank(f.Severity)
			top = f.ID
		}
	}
	check("top severity is PSK (CRITICAL)", top == "IKE-PSK")

	// 7-8: weakness predicates
	check("DES flagged weak", ikeEncWeak(1))
	check("MODP-1024 (DH 2) flagged weak", ikeDHWeak(2))

	// 9: vendor ID decode + hex parse
	check("vendor ID decodes (Cisco Unity)", strings.Contains(strings.ToLower(vendorIDName("12f5f28c457168a9702d9fe274cc0100")), "cisco"))
	vids := parseVendorIDsFromHex("12f5f28c457168a9702d9fe274cc0100")
	check("hex blob parsed to vendor IDs", len(vids) >= 1)

	// 10: IKE packet build
	pkt := buildIKEPacket(2, defaultProposals[:2])
	check("IKE packet built (>=28 bytes hdr)", len(pkt) >= 28 && pkt[17] == 0x10)
	m, err := parseIKE(pkt)
	check("the packet reads back: Main Mode, its transforms", err == nil && m.Major == 1 && m.Exchange == 2 && len(m.Proposals) == 3 &&
		m.Proposals[0].Enc == 20 && m.Proposals[1].DH == 14 && m.Proposals[2].Life == 28800)
	m, err = parseIKE(buildSAInit())
	check("IKE_SA_INIT reads back: AES, SHA2-256, MODP-2048", err == nil && m.Major == 2 && len(m.Proposals) == 1 &&
		m.Proposals[0] == IKEProposal{Enc: 7, Hash: 4, DH: 14, Life: 28800})
	_, err = parseIKE(pkt[:len(pkt)-9])
	check("a cut packet is refused", err != nil)
	check("an unknown cipher is not called weak", !ikeEncWeak(0) && ikeEncWeak(3))

	// 11-13: report exporters
	rep := buildReport("selftest", fs)
	check("summary totals findings", rep.Summary.Total == len(fs))
	js := renderReport("json", rep)
	var jv interface{}
	check("json report valid", json.Unmarshal([]byte(js), &jv) == nil)
	check("sarif report has schema", strings.Contains(renderReport("sarif", rep), "sarif"))

	fmt.Println()
	line(64)
	if fail == 0 {
		fmt.Println("  " + col(fmt.Sprintf("[✔] self-test PASSED — %d/%d checks", pass, pass), GRN+B))
		return 0
	}
	fmt.Println("  " + col(fmt.Sprintf("[✘] self-test FAILED — %d passed, %d failed", pass, fail), R+B))
	return 1
}
