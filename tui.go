package main

import (
	"fmt"
)

// the last analysis, for the export
var (
	lastTarget   string
	lastFindings []Finding
)

func interactive() {
	for {
		choice := menu("OIKEScan — IKE/IPsec VPN Scanner", []string{
			"Show default proposal set",
			"Analyse synthetic fingerprint",
			"Decode vendor IDs from hex",
			"Build IKE packet (hexdump)",
			"Show algorithm catalogues",
			"Export the last analysis",
			"Compare two reports",
		})
		switch choice {
		case "0", "00":
			clear()
			okMsg("bye")
			return
		case "H", "h":
			tuiHelp()
		case "1":
			clear()
			banner()
			renderProposalTable(defaultProposals)
			pause()
		case "2":
			clear()
			banner()
			fs := analyseFingerprint(demoFingerprint())
			lastTarget, lastFindings = "synthetic demo", fs
			warnMsg("made-up demo gateway")
			printFindingsTable(fs)
			printSummary(summarize(fs))
			pause()
		case "3":
			clear()
			banner()
			fp, err := readHex(prompt("hex blob (captured IKE packet or vendor IDs)"))
			if err != nil {
				errMsg(err.Error())
				pause()
				continue
			}
			info(fp.Banner)
			for _, v := range fp.VendorIDs {
				fmt.Printf("  %s = %s\n", v, vendorIDName(v))
			}
			if len(fp.Proposals) > 0 {
				renderProposalTable(fp.Proposals)
			}
			lastTarget, lastFindings = "hex ("+fp.Banner+")", analyseFingerprint(fp)
			pause()
		case "4":
			clear()
			banner()
			fmt.Print(hexDump(buildIKEPacket(2, defaultProposals[:3])))
			pause()
		case "5":
			clear()
			banner()
			fmt.Print(renderTransformCatalogue())
			pause()
		case "6":
			clear()
			banner()
			if lastFindings == nil {
				errMsg("nothing analysed yet: use [2] or [3] first")
				pause()
				continue
			}
			f, err := chooseFormat(prompt("format txt/md/json/csv/sarif/html"), "")
			if err == nil {
				out := prompt("output file (blank = print)")
				if err = writeOutput(out, renderReport(f, buildReport(lastTarget, lastFindings))); err == nil && out != "" {
					okMsg("wrote " + out)
				}
			}
			if err != nil {
				errMsg(err.Error())
			}
			pause()
		case "7":
			uiCompare()
		default:
			errMsg("invalid")
			pause()
		}
	}
}
