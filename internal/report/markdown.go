package report

import (
	"fmt"
	"strings"
)

// Render writes the design-partner Markdown for an organisation report.
// It prints doc as given and does not recompute counts or groups.
// An empty findings list is an empty section, not a pass.
// The text does not call a server safe or malicious.
func Render(doc OrgReport) string {
	var b strings.Builder
	b.WriteString("# Preflight report\n\n")
	writeSummary(&b, doc)
	writeFindings(&b, doc)
	writeGraph(&b, doc)
	writePolicy(&b)
	writeLimits(&b, doc)
	return b.String()
}

func writeSummary(b *strings.Builder, doc OrgReport) {
	fmt.Fprintf(b, "## Executive summary\n\n")
	fmt.Fprintf(b, "Servers: %d\n\n", len(doc.Servers))
	b.WriteString("Counts are servers that have the capability at least once. Combination counts are servers on each reach list.\n\n")
	b.WriteString("| Capability | Servers |\n")
	b.WriteString("| --- | --- |\n")
	fmt.Fprintf(b, "| shell | %d |\n", doc.Counts.Shell)
	fmt.Fprintf(b, "| network | %d |\n", doc.Counts.Network)
	fmt.Fprintf(b, "| secret_read | %d |\n", doc.Counts.SecretRead)
	fmt.Fprintf(b, "| filesystem_write | %d |\n", doc.Counts.FilesystemWrite)
	b.WriteString("\n")
	b.WriteString("| Combination | Servers |\n")
	b.WriteString("| --- | --- |\n")
	fmt.Fprintf(b, "| secret_read+network | %d |\n", len(doc.Combinations.SecretReadNetwork))
	fmt.Fprintf(b, "| shell+network | %d |\n", len(doc.Combinations.ShellNetwork))
	b.WriteString("\n")
}

func writeFindings(b *strings.Builder, doc OrgReport) {
	b.WriteString("## Findings\n\n")
	for _, server := range doc.Servers {
		fmt.Fprintf(b, "### %s\n\n", server.Name)
		fmt.Fprintf(b, "Path: `%s`\n\n", server.Path)
		if len(server.Findings) == 0 {
			b.WriteString("No findings were recorded for the reviewed files.\n\n")
			continue
		}
		b.WriteString("| Capability | Confidence | File | Line | Evidence |\n")
		b.WriteString("| --- | --- | --- | --- | --- |\n")
		for _, finding := range server.Findings {
			fmt.Fprintf(b, "| %s | %s | %s | %d | %s |\n",
				cell(finding.Capability),
				cell(finding.Confidence),
				cell(finding.Path),
				finding.Line,
				cell(finding.Evidence),
			)
		}
		b.WriteString("\n")
	}
}

func writeGraph(b *strings.Builder, doc OrgReport) {
	b.WriteString("## Org graph\n\n")
	b.WriteString("Servers grouped by capability set.\n\n")
	b.WriteString("| Capability set | Servers |\n")
	b.WriteString("| --- | --- |\n")
	for _, group := range doc.Groups {
		label := strings.Join(group.Capabilities, ", ")
		if label == "" {
			label = "no capabilities recorded"
		}
		fmt.Fprintf(b, "| %s | %s |\n", cell(label), cell(strings.Join(group.Servers, ", ")))
	}
	b.WriteString("\n")
	b.WriteString("### secret_read+network\n\n")
	writeNames(b, doc.Combinations.SecretReadNetwork)
	b.WriteString("### shell+network\n\n")
	writeNames(b, doc.Combinations.ShellNetwork)
}

func writeNames(b *strings.Builder, names []string) {
	if len(names) == 0 {
		b.WriteString("None.\n\n")
		return
	}
	for _, name := range names {
		fmt.Fprintf(b, "- %s\n", name)
	}
	b.WriteString("\n")
}

func writePolicy(b *strings.Builder) {
	b.WriteString("## Policy\n\n")
	b.WriteString("The starter policy is in policy/. It denies shell, network, secret_read, and filesystem_write unless that action is listed for the server in the allow list. The buyer reviews that policy before any gateway enforces it.\n\n")
}

func writeLimits(b *strings.Builder, doc OrgReport) {
	b.WriteString("## Limits\n\n")
	for _, server := range doc.Servers {
		fmt.Fprintf(b, "### %s\n\n", server.Name)
		fmt.Fprintf(b, "Limits used: %d files, %d bytes, binary probe %d bytes.\n\n",
			server.Limits.MaxFiles, server.Limits.MaxBytes, server.Limits.BinaryProbeBytes)
		b.WriteString("Not reviewed:\n\n")
		if len(server.NotReviewed) == 0 {
			b.WriteString("None.\n\n")
			continue
		}
		b.WriteString("| Path | Reason |\n")
		b.WriteString("| --- | --- |\n")
		for _, skip := range server.NotReviewed {
			fmt.Fprintf(b, "| %s | %s |\n", cell(skip.Path), cell(skip.Reason))
		}
		b.WriteString("\n")
	}
}

func cell(value string) string {
	value = strings.ReplaceAll(value, "\r\n", " ")
	value = strings.ReplaceAll(value, "\n", " ")
	value = strings.ReplaceAll(value, "|", "\\|")
	return value
}
