// src/utils/servicesConfig.ts
import { toBase64UrlId } from "./utils"

export const servicesConfig = {
  services: {
    VirusTotal: {
      title: "Check on VirusTotal",
      supportedTypes: ["IP", "Domain", "URL", "Hash"],
      url: (type: string, text: string) => {
        switch (type) {
          case "IP":
            return `https://www.virustotal.com/gui/ip-address/${text}`
          case "Domain":
            return `https://www.virustotal.com/gui/domain/${text}`
          case "URL":
            return `https://www.virustotal.com/gui/url/${toBase64UrlId(text)}`
          case "Hash":
            return `https://www.virustotal.com/gui/file/${text}`
          default:
            return null
        }
      }
    },
    AbuseIPDB: {
      title: "Check on AbuseIPDB",
      supportedTypes: ["IP", "Subnet"],
      url: (type: string, text: string) =>
        type === "Subnet"
          ? `https://www.abuseipdb.com/check-block/${text}`
          : `https://www.abuseipdb.com/check/${text}`
    },
    NVD: {
      title: "Check on NVD",
      supportedTypes: ["CVE"],
      url: (type: string, text: string) =>
        `https://nvd.nist.gov/vuln/detail/${text.toUpperCase()}`
    },
    Censys: {
      title: "Check on Censys",
      supportedTypes: ["IP", "Domain"],
      url: (type: string, text: string) => {
        switch (type) {
          case "IP":
            return `https://search.censys.io/hosts/${text}`
          case "Domain":
            return `https://search.censys.io/search?resource=hosts&sort=RELEVANCE&per_page=25&virtual_hosts=EXCLUDE&q=${text}`
          default:
            return null
        }
      }
    },
    IPQualityScore: {
      title: "Check on IPQualityScore",
      supportedTypes: ["IP"],
      url: (type: string, text: string) =>
        `https://www.ipqualityscore.com/free-ip-lookup-proxy-vpn-test/lookup/${text}`
    },
    IPinfo: {
      title: "Check on IPinfo",
      supportedTypes: ["IP"],
      url: (type: string, text: string) => `https://ipinfo.io/${text}`
    },
    AlienVault: {
      title: "Check on AlienVault",
      supportedTypes: ["IP", "Domain", "Hash"],
      url: (type: string, text: string) => {
        switch (type) {
          case "IP":
            return `https://otx.alienvault.com/indicator/ip/${text}`
          case "Domain":
            return `https://otx.alienvault.com/indicator/domain/${text}`
          case "Hash":
            return `https://otx.alienvault.com/indicator/file/${text}`
          default:
            return null
        }
      }
    },
    IBMXForce: {
      title: "Check on IBM X-Force",
      supportedTypes: ["IP", "Domain", "URL"],
      url: (type: string, text: string) => {
        switch (type) {
          case "IP":
            return `https://exchange.xforce.ibmcloud.com/ip/${text}`
          case "Domain":
          case "URL":
            return `https://exchange.xforce.ibmcloud.com/url/${encodeURIComponent(text)}`
          default:
            return null
        }
      }
    },
    MxToolbox: {
      title: "Check on MxToolbox",
      supportedTypes: ["IP", "Domain"],
      url: (type: string, text: string) => {
        switch (type) {
          case "IP":
            return `https://mxtoolbox.com/SuperTool.aspx?action=arin%3a${text}`
          case "Domain":
            return `https://mxtoolbox.com/SuperTool.aspx?action=dns%3a${text}`
          default:
            return null
        }
      }
    },
    Pulsedive: {
      title: "Check on Pulsedive",
      supportedTypes: ["IP", "Domain", "Hash"],
      url: (type: string, text: string) =>
        `https://pulsedive.com/indicator/${text}`
    },
    Spur: {
      title: "Check on Spur.us",
      supportedTypes: ["IP"],
      url: (type: string, text: string) => `https://spur.us/context/${text}`
    },
    PassiveDNS: {
      title: "Check on PassiveDNS (mnemonic)",
      supportedTypes: ["IP"],
      url: (type: string, text: string) =>
        `https://passivedns.mnemonic.no/#/search?query=${text}`
    },
    Hunter: {
      title: "Check on Hunter.io",
      supportedTypes: ["Email"],
      url: (type: string, text: string) =>
        `https://hunter.io/email-verifier/${text}`
    },
    Shodan: {
      title: "Check on Shodan",
      supportedTypes: ["IP"],
      url: (type: string, text: string) => `https://www.shodan.io/host/${text}`
    },
    SecurityTrails: {
      title: "Check on SecurityTrails",
      supportedTypes: ["Domain"],
      url: (type: string, text: string) =>
        `https://securitytrails.com/domain/${text}`
    },
    UrlScan: {
      title: "Check on UrlScan",
      supportedTypes: ["Domain", "URL"],
      url: (type: string, text: string) =>
        `https://urlscan.io/search/#${encodeURIComponent(text)}`
    },
    HaveIBeenPwned: {
      title: "Check on Have I Been Pwned",
      supportedTypes: ["Email"],
      url: (type: string, text: string) =>
        `https://haveibeenpwned.com/unifiedsearch/${encodeURIComponent(text)}`
    },
    MACVendors: {
      title: "Check on MAC Vendors",
      supportedTypes: ["MAC"],
      url: (type: string, text: string) => `https://api.macvendors.com/${text}`
    },
    WiresharkOUI: {
      title: "Check on Wireshark OUI Lookup",
      supportedTypes: ["MAC"],
      url: (type: string, text: string) =>
        `https://www.wireshark.org/tools/oui-lookup.html?search=${text}`
    },
    GreyNoise: {
      title: "Check on GreyNoise",
      supportedTypes: ["IP"],
      url: (type: string, text: string) => `https://viz.greynoise.io/ip/${text}`
    },
    PhishTank: {
      title: "Check on PhishTank",
      supportedTypes: ["URL"],
      url: (type: string, text: string) => `https://www.phishtank.com/`
    },
    MalwareBazaar: {
      title: "Check on MalwareBazaar",
      supportedTypes: ["Hash"],
      url: (type: string, text: string) =>
        `https://bazaar.abuse.ch/sample/${text}`
    },
    Robtex: {
      title: "Check on Robtex",
      supportedTypes: ["IP", "Domain"],
      url: (type: string, text: string) =>
        `https://www.robtex.com/${type === "Domain" ? "dns-lookup" : "ip-lookup"}/${text}`
    },
    BGPToolkit: {
      title: "Check on BGP Toolkit",
      supportedTypes: ["ASN"],
      url: (type: string, text: string) => `https://bgp.he.net/${text}`
    },
    Tria_ge: {
      title: "Check on Tria.ge",
      supportedTypes: ["Hash", "URL"],
      url: (type: string, text: string) =>
        `https://tria.ge/s?q=${encodeURIComponent(text)}`
    },
    ThreatFox: {
      title: "Check on ThreatFox",
      supportedTypes: ["IP", "Hash", "URL", "Domain"],
      url: (type: string, text: string) =>
        `https://threatfox.abuse.ch/browse.php?search=ioc%3A+${encodeURIComponent(text)}`
    },
    Google: {
      title: "Search on Google",
      supportedTypes: [
        "IP",
        "Hash",
        "URL",
        "Domain",
        "Email",
        "ASN",
        "MAC",
        "CVE",
        "Subnet"
      ],
      url: (type: string, text: string) =>
        `https://www.google.com/search?q="${encodeURIComponent(text)}"`
    },
    ViewDNS: {
      title: "Check on ViewDNS.info",
      supportedTypes: ["Domain", "IP", "ASN"],
      url: (type: string, text: string) => {
        switch (type) {
          case "IP":
            return `https://viewdns.info/reversedns/?ip=${text}`
          case "Domain":
            return `https://viewdns.info/whois/?domain=${text}`
          case "ASN":
            return `https://viewdns.info/asnlookup/?asn=${text.replace(/^AS/i, "")}`
          default:
            return null
        }
      }
    },
    CiscoTalos: {
      title: "Check on Cisco Talos",
      supportedTypes: ["IP", "Domain", "URL", "Hash"],
      url: (type: string, text: string) =>
        `https://www.talosintelligence.com/reputation_center/lookup?search=${encodeURIComponent(text)}`
    },
    URLhaus: {
      title: "Check on URLhaus",
      supportedTypes: ["IP", "Domain", "URL", "Hash"],
      url: (type: string, text: string) =>
        `https://urlhaus.abuse.ch/browse.php?search=${encodeURIComponent(text)}`
    },
    Spamhaus: {
      title: "Check on Spamhaus",
      supportedTypes: ["IP", "Domain"],
      url: (type: string, text: string) =>
        `https://check.spamhaus.org/results/?query=${encodeURIComponent(text)}`
    },
    RIPEstat: {
      title: "Check on RIPEstat",
      supportedTypes: ["IP", "Domain", "ASN", "Subnet"],
      url: (type: string, text: string) =>
        `https://stat.ripe.net/resource/${encodeURIComponent(text)}`
    },
    CloudflareRadar: {
      title: "Check on Cloudflare Radar",
      supportedTypes: ["Domain"],
      url: (type: string, text: string) =>
        `https://radar.cloudflare.com/domains/domain/${encodeURIComponent(text)}`
    },
    ThreatMiner: {
      title: "Check on ThreatMiner",
      supportedTypes: ["IP", "Domain", "Hash"],
      url: (type: string, text: string) => {
        switch (type) {
          case "IP":
            return `https://www.threatminer.org/host.php?q=${encodeURIComponent(text)}`
          case "Domain":
            return `https://www.threatminer.org/domain.php?q=${encodeURIComponent(text)}`
          case "Hash":
            return `https://www.threatminer.org/sample.php?q=${encodeURIComponent(text)}`
          default:
            return null
        }
      }
    },
    CTSearch: {
      title: "Check Certificate Transparency",
      supportedTypes: ["Domain"],
      url: (type: string, text: string) =>
        `https://crt.sh/?q=${encodeURIComponent(text)}`
    },
    CIRCLHashlookup: {
      title: "Check on CIRCL Hashlookup",
      supportedTypes: ["Hash"],
      url: (type: string, text: string) => {
        const algorithm =
          text.length === 32 ? "md5" : text.length === 40 ? "sha1" : "sha256"
        return `https://hashlookup.circl.lu/lookup/${algorithm}/${encodeURIComponent(text)}`
      }
    }
  },

  availableServices: {
    Subnet: ["AbuseIPDB", "RIPEstat", "Google"],
    IP: [
      "VirusTotal",
      "AbuseIPDB",
      "Censys",
      "IPQualityScore",
      "IPinfo",
      "AlienVault",
      "IBMXForce",
      "MxToolbox",
      "Pulsedive",
      "Spur",
      "PassiveDNS",
      "Shodan",
      "GreyNoise",
      "ViewDNS",
      "ThreatFox",
      "CiscoTalos",
      "URLhaus",
      "Spamhaus",
      "RIPEstat",
      "ThreatMiner",
      "Google"
    ],
    Domain: [
      "VirusTotal",
      "Censys",
      "AlienVault",
      "IBMXForce",
      "MxToolbox",
      "Pulsedive",
      "SecurityTrails",
      "ViewDNS",
      "Robtex",
      "ThreatFox",
      "CiscoTalos",
      "URLhaus",
      "Spamhaus",
      "RIPEstat",
      "CloudflareRadar",
      "ThreatMiner",
      "CTSearch",
      "Google"
    ],
    URL: [
      "VirusTotal",
      "IBMXForce",
      "UrlScan",
      "PhishTank",
      "Tria_ge",
      "ThreatFox",
      "CiscoTalos",
      "URLhaus",
      "Google"
    ],
    Hash: [
      "VirusTotal",
      "MalwareBazaar",
      "Pulsedive",
      "AlienVault",
      "Tria_ge",
      "ThreatFox",
      "CiscoTalos",
      "URLhaus",
      "ThreatMiner",
      "CIRCLHashlookup",
      "Google"
    ],
    Email: ["Hunter", "HaveIBeenPwned", "Google"],
    ASN: ["BGPToolkit", "ViewDNS", "RIPEstat", "Google"],
    MAC: ["MACVendors", "WiresharkOUI", "Google"],
    CVE: ["NVD", "Google"]
  }
}
