package integrations

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

func severityName(sev int) string {
	switch sev {
	case 2:
		return "CRITICAL"
	case 1:
		return "WARNING"
	default:
		return "INFO"
	}
}

func syslogSeverity(sev int) int { // 0 emerg .. 7 debug (RFC5424)
	switch sev {
	case 2:
		return 2 // crit
	case 1:
		return 4 // warning
	default:
		return 6 // info
	}
}

func cefSeverity(sev int) int { // 0..10 (Splunk/ArcSight)
	switch sev {
	case 2:
		return 9
	case 1:
		return 5
	default:
		return 2
	}
}

func clean(s string) string {
	r := strings.NewReplacer("\n", " ", "\r", " ", "|", "/")
	return strings.TrimSpace(r.Replace(s))
}

func fieldStr(ev Event, k string) string {
	if ev.Fields == nil {
		return ""
	}
	if v, ok := ev.Fields[k]; ok && v != nil {
		return clean(fmt.Sprint(v))
	}
	return ""
}

// FormatSyslogRFC5424: <PRI>1 TIMESTAMP HOST APP PID MSGID [SD] MSG
func FormatSyslogRFC5424(ev Event, hostname, app string) string {
	if hostname == "" {
		hostname = "fcf"
	}
	if app == "" {
		app = "fcf-siem"
	}
	pri := 1*8 + syslogSeverity(ev.Severity) // facility 1 (user)
	t := ev.OccurredAt
	if t.IsZero() {
		t = time.Now()
	}
	ts := t.UTC().Format("2006-01-02T15:04:05.000Z")
	msg := clean(ev.Title + " " + ev.Detail)
	if msg == "" {
		msg = clean(ev.Type)
	}
	return fmt.Sprintf("<%d>1 %s %s %s - %s [%s] %s",
		pri, ts, hostname, app, "-", ev.Type, msg)
}

// FormatCEF: CEF:0|Vendor|Product|Version|SignatureID|Name|Severity|Extension
func FormatCEF(ev Event, vendor, product, version string) string {
	if vendor == "" {
		vendor = "FCF"
	}
	if product == "" {
		product = "ControlPlane"
	}
	if version == "" {
		version = "1.0"
	}
	ext := map[string]string{
		"severity": severityName(ev.Severity), "type": clean(ev.Type),
		"clientId": clean(ev.ClientID), "title": clean(ev.Title),
		"detail": clean(ev.Detail), "incidentId": clean(ev.IncidentID),
	}
	if v := fieldStr(ev, "host"); v != "" {
		ext["host"] = v
	}
	if v := fieldStr(ev, "source_ip"); v != "" {
		ext["src"] = v
	}
	keys := make([]string, 0, len(ext))
	for k := range ext {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		v := strings.NewReplacer("\\", "\\\\", "=", "\\=", "\n", " ").Replace(ext[k])
		parts = append(parts, k+"="+v)
	}
	name := clean(ev.Title)
	if name == "" {
		name = clean(ev.Type)
	}
	return fmt.Sprintf("CEF:0|%s|%s|%s|%s|%s|%d|%s", vendor, product, version,
		clean(ev.Type), name, cefSeverity(ev.Severity), strings.Join(parts, " "))
}

// FormatLEEF (QRadar LEEF 2.0): LEEF:2.0|Vendor|Product|Version|EventID|rest
func FormatLEEF(ev Event, vendor, product, version string) string {
	if vendor == "" {
		vendor = "FCF"
	}
	if product == "" {
		product = "ControlPlane"
	}
	if version == "" {
		version = "1.0"
	}
	pairs := []struct{ k, v string }{
		{"sev", severityName(ev.Severity)}, {"type", clean(ev.Type)},
		{"clientId", clean(ev.ClientID)}, {"title", clean(ev.Title)},
		{"detail", clean(ev.Detail)}, {"incidentId", clean(ev.IncidentID)},
	}
	if v := fieldStr(ev, "host"); v != "" {
		pairs = append(pairs, struct{ k, v string }{"host", v})
	}
	var parts []string
	for _, p := range pairs {
		v := strings.NewReplacer("\n", " ", "\r", " ").Replace(p.v)
		parts = append(parts, p.k+"="+v)
	}
	return fmt.Sprintf("LEEF:2.0|%s|%s|%s|%s|%s", vendor, product, version,
		clean(ev.Type), strings.Join(parts, "\t"))
}

// FormatEvent despacha por formato; default syslog.
func FormatEvent(format string, ev Event) string {
	switch strings.ToLower(format) {
	case WireCEF:
		return FormatCEF(ev, "", "", "")
	case WireLEEF:
		return FormatLEEF(ev, "", "", "")
	default:
		return FormatSyslogRFC5424(ev, "", "")
	}
}

// severityFromLabel converte label INFO/WARNING/CRITICAL p/ int.
func severityFromLabel(label string) int {
	switch strings.ToUpper(label) {
	case "CRITICAL":
		return 2
	case "WARNING":
		return 1
	default:
		return 0
	}
}

var _ = strconv.Itoa

