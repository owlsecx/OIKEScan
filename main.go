// ============================================================================
// OIKEScan — IKE/IPsec VPN Scanner
// Author  : khaled.s.haddad
// Website : owlsec.org
// Language: Go (stdlib only, CGO disabled, static build)
// Category: ONet
// ============================================================================
package main

import (
	"flag"
	"fmt"
	"os"
	"time"
)

const (
	APPNAME  = "OIKEScan"
	SUITE    = "Owl Network Suite"
	TAGLINE  = "IKE / IPsec VPN Scanner & Analyzer"
	SUBLINE  = "IKEv1/IKEv2 · transforms · aggressive mode · PSK risk · MITRE mapping"
	VERSION  = "2.0.0"
	CATEGORY = "ONet"
	AUTHOR   = "khaled.s.haddad"
	WEBSITE  = "owlsec.org"
)

var (
	fTarget   = flag.String("target", "", "VPN gateway host[:500]")
	fProbe    = flag.Bool("probe", false, "send live IKE probes (authorised use)")
	fHex      = flag.String("hex", "", "parse a captured IKE hex blob for vendor IDs")
	fFormat   = flag.String("format", "", "report format")
	fOutput   = flag.String("output", "", "write to FILE")
	fBaseline = flag.String("baseline", "", "compare with an earlier JSON report")
	fCompare  = flag.String("compare", "", "OLD.json,NEW.json: compare two reports")
	fNoColor  = flag.Bool("no-color", false, "disable colour")
	fDemo     = flag.Bool("demo", false, "run demonstration")
	fSelf     = flag.Bool("selftest", false, "run built-in self-tests and exit")
	fVersion  = flag.Bool("version", false, "print version")
)

func usage() {
	banner()
	fmt.Println("  " + col("USAGE", CY+B) + "  oikescan [flags]          (no flags -> interactive TUI)")
	fmt.Println()
	fmt.Println("  " + col("DESCRIPTION", CY+B))
	fmt.Println("    IKE/IPsec VPN scanner & analyzer: find out which proposals a")
	fmt.Println("    gateway accepts (weak: DES/3DES/MD5/SHA1/MODP-1024), whether it speaks")
	fmt.Println("    IKEv1 and IKEv2, decode captured packets and vendor IDs, grade the crypto.")
	fmt.Println("    Packets go to UDP/500 only with --probe, on authorized targets.")
	fmt.Println()
	fmt.Println("  " + col("FLAGS", CY+B))
	helpRow("--target HOST", "VPN gateway host[:500], needs --probe")
	helpRow("--probe", "ask it: IKEv1 Main Mode and IKEv2 (AUTHORIZED use only)")
	helpRow("--hex BLOB", "read a captured IKE packet, or bare vendor IDs")
	helpRow("--format FMT", "txt|md|json|csv|sarif|html (default: ending of --output)")
	helpRow("--output FILE", "write report to FILE instead of stdout")
	helpRow("--baseline FILE", "show what changed since an earlier JSON report")
	helpRow("--compare A,B", "compare two JSON reports")
	helpRow("--demo", "run a self-contained synthetic demonstration")
	helpRow("--selftest", "run built-in self-tests and exit")
	helpRow("--no-color", "disable ANSI colors")
	helpRow("--version", "print version and exit")
	helpRow("-h, --help", "show this help")
	fmt.Println()
	fmt.Println("  " + col("EXAMPLES", CY+B))
	fmt.Println("    oikescan                                    # interactive TUI")
	fmt.Println("    oikescan --demo                             # synthetic walkthrough")
	fmt.Println("    oikescan --hex 4a131c81... --format json    # decode vendor IDs")
	fmt.Println("    oikescan --target vpn.example.com --probe   # what does it accept?")
	fmt.Println("    oikescan --target vpn.example.com --probe --baseline monday.json")
	fmt.Println("    oikescan --demo --format sarif --output ike.sarif")
	fmt.Println()
	fmt.Println("  " + col("EXIT CODES", CY+B))
	fmt.Println("    0 done, 1 no answer or unreadable input, 2 wrong usage, 3 new high finding in a comparison")
	fmt.Println()
	fmt.Println("  " + col("ATT&CK", CY+B) + "  T1600 Weaken Encryption · T1557 AiTM · T1133 External Remote Services")
	line(64)
}

func helpRow(a, b string) {
	fmt.Printf("    %s %s\n", col(pad(a, 16), W), col(b, GY))
}

func main() {
	usePackages()
	netUseAll()
	extraUseAll()
	flag.Usage = usage
	for _, a := range os.Args[1:] {
		if a == "-h" || a == "--help" || a == "help" {
			usage()
			return
		}
	}
	flag.Parse()
	if *fNoColor {
		noColor = true
	}
	if f, err := chooseFormat(*fFormat, *fOutput); err != nil {
		errMsg(err.Error())
		os.Exit(2)
	} else {
		*fFormat = f
	}
	if *fCompare != "" {
		os.Exit(compareFiles(*fCompare, *fFormat, *fOutput))
	}
	if *fVersion {
		fmt.Printf("%s %s (%s)\n", APPNAME, VERSION, CATEGORY)
		return
	}
	if *fSelf {
		os.Exit(runSelfTest())
	}
	if *fDemo {
		runDemo()
		return
	}
	if *fTarget != "" || *fHex != "" || *fProbe {
		runCLI()
		return
	}
	interactive()
}

func emitReport(fs []Finding, target string) {
	if *fBaseline != "" {
		os.Exit(compareWith(*fBaseline, buildReport(target, fs), *fFormat, *fOutput))
	}
	if err := writeOutput(*fOutput, renderReport(*fFormat, buildReport(target, fs))); err != nil {
		errMsg(err.Error())
		os.Exit(1)
	}
}

func runCLI() {
	if *fHex != "" {
		fp, err := readHex(*fHex)
		if err != nil {
			errMsg(err.Error())
			os.Exit(1)
		}
		emitReport(analyseFingerprint(fp), "hex ("+fp.Banner+")")
		return
	}
	if *fTarget == "" {
		errMsg("--probe needs --target HOST")
		os.Exit(2)
	}
	if !*fProbe {
		errMsg("nothing measured: add --probe (only for gateways you may test), or give a captured packet with --hex")
		os.Exit(2)
	}
	fp, err := liveProbe(*fTarget, 2*time.Second)
	if err != nil {
		errMsg(err.Error())
		os.Exit(1)
	}
	emitReport(analyseFingerprint(fp), *fTarget)
}

func runDemo() {
	banner()
	okMsg("OIKEScan demonstration (synthetic VPN fingerprint)")
	if *fOutput != "" {
		emitReport(analyseFingerprint(demoFingerprint()), "synthetic demo")
		okMsg("wrote " + *fOutput)
		return
	}
	fp := demoFingerprint()
	info("target: " + fp.Target)
	kv("IKEv1", boolStr(fp.IKEv1))
	kv("IKEv2", boolStr(fp.IKEv2))
	kv("Aggressive", boolStr(fp.AggressiveMode))
	kv("NAT-T", boolStr(fp.NATTraversal))
	fmt.Println()
	info("proposals:")
	renderProposalTable(fp.Proposals)
	fmt.Println()
	fs := analyseFingerprint(fp)
	printFindingsTable(fs)
	printSummary(summarize(fs))
	fmt.Println()
	info("sample IKE Main Mode packet:")
	pkt := buildIKEPacket(2, defaultProposals[:2])
	fmt.Print(hexDump(pkt))
	info("vendor IDs:")
	for _, v := range fp.VendorIDs {
		fmt.Printf("  %s = %s\n", v, vendorIDName(v))
	}
	okMsg("demo complete")
}
