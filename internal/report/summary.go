package report

import (
	"sort"
	"strings"
)

// capabilityOrder is the order used inside one capability set.
var capabilityOrder = []string{"shell", "network", "secret_read", "filesystem_write"}

// Summarize counts capabilities, lists the two reaches, and groups servers
// by the capabilities they actually have. Confidence is ignored. A skip does
// not add or remove a capability, and the server's skip records stay on the
// report.
func Summarize(servers []ServerReport) OrgReport {
	copied := make([]ServerReport, 0, len(servers))
	for _, server := range servers {
		if server.Findings == nil {
			server.Findings = []Finding{}
		}
		if server.NotReviewed == nil {
			server.NotReviewed = []Skip{}
		}
		copied = append(copied, server)
	}
	doc := OrgReport{
		Servers: copied,
		Combinations: Combinations{
			SecretReadNetwork: []string{},
			ShellNetwork:      []string{},
		},
		Groups: []Group{},
	}
	grouped := map[string][]string{}
	for _, server := range copied {
		has := capabilitiesOf(server)
		if has["shell"] {
			doc.Counts.Shell++
		}
		if has["network"] {
			doc.Counts.Network++
		}
		if has["secret_read"] {
			doc.Counts.SecretRead++
		}
		if has["filesystem_write"] {
			doc.Counts.FilesystemWrite++
		}
		if has["secret_read"] && has["network"] {
			doc.Combinations.SecretReadNetwork = append(doc.Combinations.SecretReadNetwork, server.Name)
		}
		if has["shell"] && has["network"] {
			doc.Combinations.ShellNetwork = append(doc.Combinations.ShellNetwork, server.Name)
		}
		key := setKey(has)
		grouped[key] = append(grouped[key], server.Name)
	}
	sort.Strings(doc.Combinations.SecretReadNetwork)
	sort.Strings(doc.Combinations.ShellNetwork)
	keys := make([]string, 0, len(grouped))
	for key := range grouped {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		names := append([]string(nil), grouped[key]...)
		sort.Strings(names)
		doc.Groups = append(doc.Groups, Group{
			Capabilities: splitKey(key),
			Servers:      names,
		})
	}
	return doc
}

func capabilitiesOf(server ServerReport) map[string]bool {
	has := map[string]bool{}
	for _, finding := range server.Findings {
		switch finding.Capability {
		case "shell", "network", "secret_read", "filesystem_write":
			has[finding.Capability] = true
		}
	}
	return has
}

func setKey(has map[string]bool) string {
	parts := make([]string, 0, len(capabilityOrder))
	for _, capability := range capabilityOrder {
		if has[capability] {
			parts = append(parts, capability)
		}
	}
	return strings.Join(parts, ",")
}

func splitKey(key string) []string {
	if key == "" {
		return []string{}
	}
	return strings.Split(key, ",")
}
