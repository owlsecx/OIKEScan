package main

import (
	"fmt"
	"strings"
)

// ============================================================================
//  Help & Usage  (interactive menu [H])  +  self-test
// ============================================================================

var owlHelpAbout = []string{
	"OIKEScan is an IKE / IPsec VPN scanner and analyzer for authorized assessments. " +
		"It asks a gateway which phase-1 proposals it accepts, reads captured packets, decodes vendor IDs and grades " +
		"the crypto posture of a VPN endpoint.",
	"",
	"It flags IKEv1 Aggressive Mode (identity exposure + offline PSK cracking), weak " +
		"transforms (DES/3DES, MD5/SHA1, MODP-1024 and below), PSK-with-Aggressive-Mode, " +
		"and IKEv1-only gateways — mapping each to MITRE ATT&CK (T1600/T1557/T1133/T1110). " +
		"It is OFFLINE by default; live UDP/500 probing happens only with --probe.",
}

var owlHelpFlow = []string{
	"Pick [2] Analyse synthetic fingerprint first to see a full graded report.",
	"Use [1] / [5] to review the default proposal set and algorithm catalogues.",
	"Use [3] Decode vendor IDs from hex on a captured IKE blob, [4] to view a packet.",
	"Use [6] to export the last analysis of [2] or [3], [7] to compare two JSON reports.",
	"Live probing is CLI-only: oikescan --target HOST --probe (authorized use).",
	"Type the number and press Enter. [00] exits, [H] opens this help.",
}

var owlHelpMenu = []owlHelpItem{
	{"1", "Show default proposal set — the phase-1 transforms this tool models."},
	{"2", "Analyse synthetic fingerprint — full graded demo report + findings."},
	{"3", "Decode vendor IDs from hex — paste a captured IKE packet or bare vendor IDs."},
	{"4", "Build IKE packet (hexdump) — inspect a synthesized Main Mode packet."},
	{"5", "Show algorithm catalogues — IKE encryption algs and DH groups."},
	{"6", "Export the last analysis — txt/md/json/csv/sarif/html."},
	{"7", "Compare two reports — new and resolved findings of two JSON reports."},
	{"H", "This help & usage screen (two pages)."},
	{"00", "Exit."},
}

var owlHelpTips = []owlHelpItem{
	{"*", "Aggressive Mode + PSK is the classic finding: it enables offline PSK dictionary attacks."},
	{"*", "MODP-1024 (DH group 2) and below are weak; require 2048-bit+ or EC groups 19/20/31."},
	{"*", "DES/3DES and MD5/SHA1 are deprecated; prefer AES-GCM and SHA2."},
	{"*", "Vendor IDs leak product/version (Cisco Unity, NAT-T, DPD) — useful for fingerprinting."},
	{"*", "--probe sends real packets to UDP/500 — only against targets you are authorized to test."},
	{"*", "The probe sends Main Mode and IKE_SA_INIT only, so Aggressive Mode is judged from captured packets (--hex)."},
	{"*", "--demo needs no network; --selftest validates the analysis engine offline."},
}

func owlHelpCLI() { usage() }

// ---------------------------------------------------------------------------
// Help & Usage  (interactive menu [H])
// Page 1: in-app guide (what the tool does, every menu option, tips).
// Page 2: the full command-line reference (same text as --help).
// ---------------------------------------------------------------------------

type owlHelpItem struct{ key, text string }

func owlHelpWrap(s string, width int) []string {
	var out []string
	for _, para := range strings.Split(s, "\n") {
		words := strings.Fields(para)
		if len(words) == 0 {
			out = append(out, "")
			continue
		}
		cur := ""
		for _, w := range words {
			if cur != "" && len([]rune(cur))+1+len([]rune(w)) > width {
				out = append(out, cur)
				cur = w
			} else if cur == "" {
				cur = w
			} else {
				cur += " " + w
			}
		}
		out = append(out, cur)
	}
	return out
}

func owlHelpTitle(t string) {
	fmt.Println()
	fmt.Println("  " + col("▸ "+t, B+CY))
}

func owlHelpPara(lines []string) {
	for _, l := range lines {
		for _, w := range owlHelpWrap(l, 60) {
			fmt.Println("    " + col(w, W))
		}
	}
}

func owlHelpRows(items []owlHelpItem) {
	kw := 0
	for _, it := range items {
		if n := len([]rune(it.key)); n > kw {
			kw = n
		}
	}
	for _, it := range items {
		k := "[" + it.key + "]" + strings.Repeat(" ", kw-len([]rune(it.key)))
		for i, w := range owlHelpWrap(it.text, 56-kw) {
			if i == 0 {
				fmt.Println("    " + col(k, YLW+B) + "  " + col(w, W))
			} else {
				fmt.Println("    " + strings.Repeat(" ", kw+2) + "  " + col(w, W))
			}
		}
	}
}

func owlHelpRule() { fmt.Println(col(strings.Repeat("─", 66), CY)) }

func tuiHelp() {
	clear()
	banner()
	owlHelpRule()
	fmt.Println("  " + col("⬡  Help & Usage — "+APPNAME, B+CY))
	owlHelpRule()
	owlHelpTitle("WHAT IT DOES")
	owlHelpPara(owlHelpAbout)
	owlHelpTitle("HOW TO USE THE MENU")
	owlHelpPara(owlHelpFlow)
	owlHelpTitle("MENU OPTIONS")
	owlHelpRows(owlHelpMenu)
	owlHelpTitle("TIPS")
	owlHelpRows(owlHelpTips)
	fmt.Println()
	owlHelpRule()
	fmt.Println("  " + col("Next page: command-line flags & copy-paste examples", DIM))
	pause()
	clear()
	owlHelpCLI()
	fmt.Println()
	fmt.Println("  " + col("Tip: the same reference is printed by  "+APPNAME+" --help", DIM))
	pause()
}
