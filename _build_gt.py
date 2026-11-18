"""Build the 5 ground_truth/<stem>.json files from curated decisions.

Methodology (per the requested process):
- Base = LLM predictions; missed real IOCs (found by the regex scan of the PDF
  text) added with source="manual". source="llm" means the value was in the LLM
  prediction base.
- hash / cve / ipv4 are auto-accepted EXCEPT explicitly-listed false positives
  (version numbers misread as IPs, a URL-path id misread as a hash, DoH-resolver
  IPs that are represented as URLs).
- domain / url are include-listed (only curated true IOCs); everything else
  (code identifiers, report IDs, citation/reference links, truncated fragments)
  is excluded.
- Contact / administrative emails are recorded with verified=false so a correct
  extractor is expected NOT to emit them.
"""

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent
RES = ROOT / "results"
GT = ROOT / "ground_truth"

STEM_TO_FILENAME = {
    "cisa_blackcat": "cisa_blackcat.pdf",
    "MALWARE-ANALYSIS-REPORT-BRICKSTORM-BACKDOOR": "MALWARE-ANALYSIS-REPORT-BRICKSTORM-BACKDOOR.pdf",
    "tracking-iran-apt-screening-serpens": "tracking-iran-apt-screening-serpens.pdf",
    "2026-VulnCheck-Exploit-Intelligence-Report": "2026-VulnCheck-Exploit-Intelligence-Report.pdf",
    "Security Bulletin - february 2026": "Security Bulletin - february 2026.pdf",
}

# Auto-accept types, minus these explicit false positives (per-stem).
HASH_EXCLUDE = {
    # 32-hex meeting id inside a URL path, not a file hash:
    "tracking-iran-apt-screening-serpens": {"edcdba624ddb43c2a1dcf334aa493068"},
}
IPV4_EXCLUDE = {
    # Chrome/NNN.0.0.0 user-agent version numbers, not IP addresses:
    "tracking-iran-apt-screening-serpens": {"146.0.0.0", "144.0.0.0"},
    # public DoH resolver IPs — represented as URLs, not separate IP IOCs:
    "MALWARE-ANALYSIS-REPORT-BRICKSTORM-BACKDOOR": {"45.90.28.160", "45.90.30.160"},
}

# Curated true-IOC domains (lowercase). Anything not listed is excluded.
DOMAIN_INCLUDE = {
    "cisa_blackcat": {
        "fisa99.screenconnect.com",
        "instance-qqemas-relay.screenconnect.com",
        "instance-rbjvws-relay.screenconnect.com",
        "pcrendal.com",
        "resources.docusong.com",
    },
    "MALWARE-ANALYSIS-REPORT-BRICKSTORM-BACKDOOR": set(),
    "tracking-iran-apt-screening-serpens": {
        "buisness-centeral-transportation.azurewebsites.net",
        "buisness-centeral-transportation.com",
        "buisness-centeral.azurewebsites.net",
        "business-startup.azurewebsites.net",
        "business-startup.org",
        "businessstartup.azurewebsites.net",
        "docspace-twpf0e.onlyoffice.com",
        "docspace-y4cumb.onlyoffice.com",
        "elementshift.azurewebsites.net",
        "licencemanagers.azurewebsites.net",
        "licencesupporting.azurewebsites.net",
        "nanomatrix.azurewebsites.net",
        "peerdistsvcmanagers.azurewebsites.net",
        "premier-healthadvisory.azurewebsites.net",
        "premierhealthadvisory.azurewebsites.net",
        "premierhealthadvisory.com",
        "quantumweave.azurewebsites.net",
        "ramiltons-finance.azurewebsites.net",
        "ramiltonsfinance.azurewebsites.net",
        "ramiltonsfinance.com",
        "themesmanagers.azurewebsites.net",
        "themesprovidermanagers.azurewebsites.net",
    },
    "2026-VulnCheck-Exploit-Intelligence-Report": set(),
    "Security Bulletin - february 2026": set(),
}

# Curated true-IOC URLs (lowercase). Anything not listed is excluded.
DOH_C2 = "MALWARE-ANALYSIS-REPORT-BRICKSTORM-BACKDOOR"
URL_INCLUDE = {
    "cisa_blackcat": set(),
    DOH_C2: {
        "https://1.0.0.1/dns-query", "https://1.1.1.1/dns-query",
        "https://149.112.112.11/dns-query", "https://149.112.112.112/dns-query",
        "https://149.248.11.71/rest/apisession",
        "https://45.90.28.160/dns-query", "https://45.90.30.160/dns-query",
        "https://8.8.4.4/dns-query", "https://8.8.8.8/dns-query",
        "https://9.9.9.11/dns-query", "https://9.9.9.9/dns-query",
    },
    "tracking-iran-apt-screening-serpens": {
        "https://2117.filemail.com/api/file/get?filekey=t0enwq6nughkw_klfdxpbew_um6nskg9zwnrq_5lrkrlluo35pv8m3tkv1lqf3zzzdum",
        "https://docspace-y4cumb.onlyoffice.com/storage/files/root/folder_3602000/file_3601577/v1/content.zip",
        "https://elementshift.azurewebsites.net",
        "https://nanomatrix.azurewebsites.net",
        "https://quantumweave.azurewebsites.net",
    },
    "2026-VulnCheck-Exploit-Intelligence-Report": set(),
    "Security Bulletin - february 2026": set(),
}

# Emails to keep but flag verified=false (contact/admin/CERT), and to drop entirely.
EMAIL_VERIFIED_FALSE = {
    "report@cisa.dhs.gov", "report@cisa.gov", "soc@cisecurity.org",
    "contact@cisa.dhs.gov", "contact@cyber.gc.ca",
    "incident@cert.gov.vu", "info@cert.gov.vu",
}
EMAIL_DROP = {"username@domain.local"}  # placeholder/example, not an IOC


def main():
    GT.mkdir(exist_ok=True)
    for stem, filename in STEM_TO_FILENAME.items():
        cands = json.loads((RES / f"_cand_{stem}.json").read_text(encoding="utf-8"))
        iocs = []
        for e in cands:
            t, v = e["type"], e["value"]
            src = "llm" if e["llm"] else "manual"
            vlow = v.lower()

            if t in ("hash", "cve", "ipv4"):
                if vlow in {x.lower() for x in HASH_EXCLUDE.get(stem, set())} and t == "hash":
                    continue
                if t == "ipv4" and v in IPV4_EXCLUDE.get(stem, set()):
                    continue
                iocs.append({"type": t, "value": v, "verified": True, "source": src})
            elif t == "domain":
                if vlow in DOMAIN_INCLUDE.get(stem, set()):
                    iocs.append({"type": t, "value": v, "verified": True, "source": src})
            elif t == "url":
                if vlow in URL_INCLUDE.get(stem, set()):
                    iocs.append({"type": t, "value": v, "verified": True, "source": src})
            elif t == "email":
                if vlow in EMAIL_DROP:
                    continue
                verified = vlow not in EMAIL_VERIFIED_FALSE
                iocs.append({"type": t, "value": v, "verified": verified, "source": src})
            # ipv6 / file_path / registry-not-present: skipped (outside shared taxonomy)

        out = {"filename": filename, "iocs": iocs}
        (GT / f"{stem}.json").write_text(
            json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8"
        )
        # summary
        from collections import Counter
        vt = [i for i in iocs if i["verified"]]
        vf = [i for i in iocs if not i["verified"]]
        ct = Counter(i["type"] for i in vt)
        print(f"{filename}: gold(verified=true)={len(vt)} {dict(ct)} | verified=false={len(vf)}")


if __name__ == "__main__":
    main()
