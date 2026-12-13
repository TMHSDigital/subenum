package output

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/TMHSDigital/subenum/internal/dns"
)

// SARIF (2.1.0) output for takeover candidates (#129), so findings can be
// uploaded to GitHub code scanning (or any SARIF consumer) and tracked,
// triaged and dismissed there. Only names with a takeover hint are results;
// a run with none writes a valid document with no results.

const sarifHelp = "https://tmhsdigital.github.io/subenum/"

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version,omitempty"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID                   string         `json:"id"`
	Name                 string         `json:"name"`
	ShortDescription     sarifText      `json:"shortDescription"`
	FullDescription      sarifText      `json:"fullDescription"`
	HelpURI              string         `json:"helpUri"`
	DefaultConfiguration sarifRuleLevel `json:"defaultConfiguration"`
	Properties           sarifRuleProps `json:"properties"`
}

type sarifRuleLevel struct {
	Level string `json:"level"`
}

type sarifRuleProps struct {
	Tags             []string `json:"tags"`
	SecuritySeverity string   `json:"security-severity"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	Level               string            `json:"level"`
	Message             sarifText         `json:"message"`
	Locations           []sarifLocation   `json:"locations"`
	PartialFingerprints map[string]string `json:"partialFingerprints"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysical `json:"physicalLocation"`
}

type sarifPhysical struct {
	ArtifactLocation sarifArtifact `json:"artifactLocation"`
}

type sarifArtifact struct {
	URI string `json:"uri"`
}

// takeoverRule maps a takeover marker ("dangling", "provider:heroku",
// "dangling:heroku") to its SARIF rule.
func takeoverRule(marker string) sarifRule {
	kind, provider, _ := strings.Cut(marker, ":")
	r := sarifRule{HelpURI: sarifHelp + "cli.html", Properties: sarifRuleProps{Tags: []string{"security", "subdomain-takeover", "dns"}}}
	switch {
	case kind == "dangling-ns":
		r.ID, r.Name = "subenum/dangling-ns", "DanglingNS"
		r.ShortDescription.Text = "Subzone is delegated to a name server that does not exist"
		r.FullDescription.Text = "The subdomain is delegated (NS records) to a name server whose name returns NXDOMAIN. Whoever registers that name answers for the whole subzone. Remove the delegation or point it at name servers you control."
		r.DefaultConfiguration.Level, r.Properties.SecuritySeverity = "error", "8.6"
	case kind == "dangling-srv":
		r.ID, r.Name = "subenum/dangling-srv", "DanglingSRV"
		r.ShortDescription.Text = "Service record points at a host that does not exist"
		r.FullDescription.Text = "The subdomain is a service (SRV record) whose target host returns NXDOMAIN. Whoever registers that host receives the service's clients. Remove the record or point it at a host you control."
		r.DefaultConfiguration.Level, r.Properties.SecuritySeverity = "error", "7.5"
	case kind == "dangling" && provider == "":
		r.ID, r.Name = "subenum/dangling-cname", "DanglingCNAME"
		r.ShortDescription.Text = "CNAME points at a name that does not exist"
		r.FullDescription.Text = "The subdomain is an alias for a name that returns NXDOMAIN. Whoever registers or claims that name may control the subdomain. Remove the record or reclaim the target."
		r.DefaultConfiguration.Level, r.Properties.SecuritySeverity = "error", "7.5"
	case kind == "dangling":
		r.ID, r.Name = "subenum/dangling-cname/"+provider, "DanglingCNAMEAt"+provider
		r.ShortDescription.Text = "CNAME points at an unclaimed " + provider + " name"
		r.FullDescription.Text = "The subdomain is an alias for a " + provider + " name that returns NXDOMAIN. " + provider + " lets anyone claim such names, so this is a likely subdomain takeover. Remove the record or reclaim the resource."
		r.DefaultConfiguration.Level, r.Properties.SecuritySeverity = "error", "8.6"
	default:
		r.ID, r.Name = "subenum/takeover-prone-provider/"+provider, "TakeoverProneProvider"+provider
		r.ShortDescription.Text = "CNAME points at " + provider + ", a takeover-prone service"
		r.FullDescription.Text = "The subdomain is an alias for a " + provider + " resource. It resolves today, but if the resource is deleted while the record stays, anyone can claim it. Keep the record and the resource in the same lifecycle."
		r.DefaultConfiguration.Level, r.Properties.SecuritySeverity = "note", "3.0"
	}
	return r
}

// zoneRules are the zone exposures a -stats target records (#590): a name
// server that allows a zone transfer, and a zone signed with NSEC, whose
// names anyone can list by walking it.
var zoneRules = map[string]sarifRule{
	"axfr": {
		ID: "subenum/axfr-allowed", Name: "ZoneTransferAllowed", HelpURI: sarifHelp + "discovery.html",
		ShortDescription:     sarifText{Text: "A name server allows a full zone transfer"},
		FullDescription:      sarifText{Text: "A name server of the zone answered an AXFR request from this host, so anyone can download every name and record in the zone. Allow zone transfers only to your secondary name servers (by address or TSIG key)."},
		DefaultConfiguration: sarifRuleLevel{Level: "warning"},
		Properties:           sarifRuleProps{Tags: []string{"security", "dns", "zone-transfer"}, SecuritySeverity: "5.3"},
	},
	"nsec": {
		ID: "subenum/nsec-walkable", Name: "NSECWalkableZone", HelpURI: sarifHelp + "discovery.html",
		ShortDescription:     sarifText{Text: "The zone is signed with NSEC, so its names can be listed"},
		FullDescription:      sarifText{Text: "The zone proves that names do not exist with NSEC records, which chain its names in order, so anyone can list every name by walking the chain. If the names should not be public, sign the zone with NSEC3 (with opt-out off) or use compact denial of existence."},
		DefaultConfiguration: sarifRuleLevel{Level: "note"},
		Properties:           sarifRuleProps{Tags: []string{"security", "dns", "dnssec"}, SecuritySeverity: "3.1"},
	},
}

// WriteSARIF writes the takeover candidates among results, and the zone
// exposures targets record (#590), to path as a SARIF 2.1.0 log,
// atomically. version is the tool version.
func WriteSARIF(path, version string, results []Result, targets []TargetSummary) error {
	rules := map[string]sarifRule{}
	var out []sarifResult
	zone := func(kind, domain, msg string) {
		rule := zoneRules[kind]
		rules[rule.ID] = rule
		sum := sha256.Sum256([]byte(domain + "\x00" + rule.ID))
		out = append(out, sarifResult{
			RuleID:              rule.ID,
			Level:               rule.DefaultConfiguration.Level,
			Message:             sarifText{Text: msg},
			Locations:           []sarifLocation{{PhysicalLocation: sarifPhysical{ArtifactLocation: sarifArtifact{URI: domain}}}},
			PartialFingerprints: map[string]string{"subenumZone/v1": hex.EncodeToString(sum[:16])},
		})
	}
	for _, t := range targets {
		if len(t.AXFRAllowed) > 0 {
			zone("axfr", t.Domain, fmt.Sprintf("%s: %s allowed a full zone transfer. %s.", t.Domain, strings.Join(t.AXFRAllowed, ", "), zoneRules["axfr"].ShortDescription.Text))
		}
		if t.ZoneDenial == "nsec" {
			zone("nsec", t.Domain, fmt.Sprintf("%s: %s.", t.Domain, zoneRules["nsec"].ShortDescription.Text))
		}
	}
	for _, r := range results {
		if r.Takeover == "" {
			continue
		}
		rule := takeoverRule(r.Takeover)
		rules[rule.ID] = rule
		target, alias := "", ""
		var servers []string
		for _, rec := range r.Records {
			switch rec.Type {
			case "CNAME":
				target = strings.TrimSuffix(rec.Value, ".")
			case "NS":
				servers = append(servers, strings.TrimSuffix(rec.Value, "."))
			case "HTTPS":
				if t := dns.HTTPSTarget(rec); t != "" && strings.HasPrefix(rec.Value, "0 ") && alias == "" {
					alias = t
				}
			}
		}
		msg := fmt.Sprintf("%s: %s", r.Subdomain, rule.ShortDescription.Text)
		switch {
		case target != "":
			msg = fmt.Sprintf("%s is a CNAME for %s. %s.", r.Subdomain, target, rule.ShortDescription.Text)
		case alias != "" && !strings.HasPrefix(r.Takeover, "dangling-"):
			msg = fmt.Sprintf("%s has an HTTPS alias to %s. %s.", r.Subdomain, alias, rule.ShortDescription.Text)
		case len(servers) > 0:
			msg = fmt.Sprintf("%s is delegated to %s. %s.", r.Subdomain, strings.Join(servers, ", "), rule.ShortDescription.Text)
		}
		sum := sha256.Sum256([]byte(r.Subdomain + "\x00" + r.Takeover))
		out = append(out, sarifResult{
			RuleID:              rule.ID,
			Level:               rule.DefaultConfiguration.Level,
			Message:             sarifText{Text: msg},
			Locations:           []sarifLocation{{PhysicalLocation: sarifPhysical{ArtifactLocation: sarifArtifact{URI: r.Subdomain}}}},
			PartialFingerprints: map[string]string{"subenumTakeover/v1": hex.EncodeToString(sum[:16])},
		})
	}
	ids := make([]string, 0, len(rules))
	for id := range rules {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	driver := sarifDriver{Name: "subenum", Version: version, InformationURI: sarifHelp, Rules: []sarifRule{}}
	for _, id := range ids {
		driver.Rules = append(driver.Rules, rules[id])
	}
	if out == nil {
		out = []sarifResult{}
	}
	doc := sarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs:    []sarifRun{{Tool: sarifTool{Driver: driver}, Results: out}},
	}
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	return WriteFile(path, append(data, '\n'))
}
