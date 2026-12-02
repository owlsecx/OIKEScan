package main

import "fmt"

func interactive() {
	for {
		choice := menu("OIKEScan — IKE/IPsec VPN Scanner", []string{
			"Show default proposal set",
			"Analyse synthetic fingerprint",
			"Decode vendor IDs from hex",
			"Build IKE packet (hexdump)",
			"Show algorithm catalogues",
			"Export report",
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
			printFindingsTable(fs)
			printSummary(summarize(fs))
			pause()
		case "3":
			clear()
			banner()
			h := prompt("hex blob")
			for _, v := range parseVendorIDsFromHex(h) {
				fmt.Printf("  %s = %s\n", v, vendorIDName(v))
			}
			pause()
		case "4":
			clear()
			banner()
			fmt.Print(hexDump(buildIKEPacket(2, defaultProposals[:3])))
			pause()
		case "5":
			clear()
			banner()
			info("Encryption:")
			for k, v := range ikeEncryptionAlgs {
				fmt.Printf("  %2d %s\n", k, v)
			}
			info("DH Groups:")
			for k, v := range ikeDHGroups {
				fmt.Printf("  %2d %s\n", k, v)
			}
			pause()
		case "6":
			clear()
			banner()
			f := prompt("format")
			if f == "" {
				f = "txt"
			}
			writeOutput(prompt("output"), renderReport(f, buildReport("ike", analyseFingerprint(demoFingerprint()))))
			pause()
		default:
			errMsg("invalid")
			pause()
		}
	}
}
