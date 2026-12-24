package preflight

import (
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net"
	"strconv"
)

const renderSchemaVersion = 1

type renderedResult struct {
	SchemaVersion int    `json:"schema_version"`
	Status        string `json:"status"`
	Reason        string `json:"reason"`
	Endpoint      string `json:"endpoint"`
	EvidenceScope string `json:"evidence_scope,omitempty"`
}

type presentation struct {
	renderedResult
	Label, Explanation, Port string
	CSSState                 string
}

// reasons are intentionally closed: never expose native collector diagnostics,
// names, process identifiers, or path-like text supplied by any caller.
var safeReasons = map[string]string{
	"same_worktree":             "The observed listener is associated with the expected working tree.",
	"different_worktree":        "The observed listener is associated with a different working tree.",
	"invalid_input":             "The request was not valid for this local check.",
	"project_unknown":           "The expected working tree could not be verified.",
	"no_listener":               "No listener was observed at the requested endpoint. No working-tree match can be confirmed.",
	"bsd_listener_not_observed":  "No BSD TCP listener was observed at the requested endpoint. Other networking providers are outside this evidence scope.",
	"listener_scope_unknown":    "Listener evidence was unavailable or incomplete for this local endpoint.",
	"listener_ambiguous":        "Multiple or ambiguous listener observations prevent a reliable match.",
	"listener_owner_unknown":    "The operating system did not identify a unique, inspectable listener owner.",
	"listener_cwd_unknown":      "The working directory could not be read for the observed listener.",
	"listener_worktree_unknown": "The observed working directory could not be assigned to a supported working tree.",
	"listener_changed":          "The evidence changed during collection. No working-tree match can be confirmed.",
	"unsupported_platform":      "This operating system or collection method is not supported for this check.",
}

func decision(result Result) (presentation, error) {
	if result.Port < 1 || result.Port > 65535 {
		return presentation{}, errors.New("invalid report endpoint")
	}
	address := result.Address
	if address == "" {
		address = IPv4Loopback
	}
	if address != IPv4Loopback && address != IPv6Loopback {
		return presentation{}, errors.New("invalid report endpoint")
	}
	port := strconv.Itoa(result.Port)
	base := renderedResult{
		SchemaVersion: renderSchemaVersion,
		Endpoint:      net.JoinHostPort(address, port),
		EvidenceScope: passiveReportScope,
		Status:        string(StatusUnknown),
		Reason:        "listener_scope_unknown",
	}
	label, style := "Unknown", "unknown"
	switch result.Status {
	case StatusMatch:
		base.Status, base.Reason = string(StatusMatch), "same_worktree"
		label, style = "Same worktree", "match"
	case StatusDifferent:
		base.Status, base.Reason = string(StatusDifferent), "different_worktree"
		label, style = "Different worktree", "different"
	case StatusUnknown:
		if _, ok := safeReasons[result.Reason]; ok && result.Reason != "same_worktree" &&
			result.Reason != "different_worktree" &&
			(result.Reason != "bsd_listener_not_observed" || passiveReportScope != "") {
			base.Reason = result.Reason
		}
	}
	return presentation{
		renderedResult: base, Label: label, Explanation: safeReasons[base.Reason],
		Port: port, CSSState: style,
	}, nil
}

const reportLimits = "A point-in-time ownership check, not an HTTP health check, a server identity assertion, or a guarantee about what will listen next."
const darwinPreviewLimits = " Scope: experimental Darwin BSD TCP evidence only; other network providers, proxies and forwarding are not certified."
const reportPrivacy = "Only the requested loopback endpoint and a scoped result are shown. No process IDs, branch labels, or paths are included."
const reportNoActions = "Inspection only. No request was sent to the listener; no process was started, stopped, or changed."

// Render writes one privacy-limited decision in the requested format.
func Render(w io.Writer, result Result, format string) error {
	if w == nil {
		return errors.New("missing report writer")
	}
	view, err := decision(result)
	if err != nil {
		return err
	}
	limits := reportLimits
	if passiveReportScope != "" {
		limits += darwinPreviewLimits
	}
	switch format {
	case "json":
		out := json.NewEncoder(w)
		out.SetIndent("", "  ")
		return out.Encode(view.renderedResult)
	case "text":
		_, err := fmt.Fprintf(w, "Agent Preflight\n%s · %s\n%s\n\n%s\n%s\n", view.Endpoint, view.Label,
			view.Explanation, limits, reportNoActions)
		return err
	case "html":
		return reportPage.Execute(w, struct {
			presentation
			Limits, Privacy, NoActions string
		}{view, limits, reportPrivacy, reportNoActions})
	default:
		return errors.New("unsupported report format")
	}
}

var reportPage = template.Must(template.New("preflight").Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>Agent Preflight | Worktree ownership report</title>
<style>
:root{color-scheme:light;--base:#eff2f0;--ink:#1b2b2b;--muted:#4a6562;--paper:#fffefa;--line:#d6dfda;--hero:#173739;--hero-light:#dcefed;--match:#166247;--different:#8c341c;--unknown:#6b4c0e;font:16px/1.55 system-ui,-apple-system,sans-serif;color:var(--ink);background:var(--base)}*{box-sizing:border-box}body{margin:0}main{max-width:980px;margin:auto;padding:30px 20px}
.hero{color:#f1f9f7;background:radial-gradient(ellipse at 100% 15%,#346567,transparent 58%),var(--hero);border-radius:24px;padding:clamp(19px,4vw,43px)}.hero h1{margin:.14em 0 .2em;font-size:clamp(2rem,7vw,4.2rem);line-height:1.06;letter-spacing:-.055em}.hero p:not(.eyebrow){margin:.5em 0 0;color:var(--hero-light);max-width:52ch}
.eyebrow{font:750 .73rem/1.3 ui-monospace,SFMono-Regular,monospace;letter-spacing:.12em;text-transform:uppercase;margin:0;color:var(--muted)}.hero .eyebrow{color:#a0dfd5}
.decision,.note{border:1px solid var(--line);background:var(--paper);border-radius:17px;padding:17px 20px;min-width:0}.decision{margin:14px 0;display:grid;grid-template-columns:minmax(0,1fr) auto;gap:15px;align-items:start}.decision h2{margin:.1em 0 .26em;font-size:clamp(1.36rem,3.5vw,2.18rem);line-height:1.15;letter-spacing:-.025em}.decision p:not(.eyebrow){margin:.35em 0}
.marker{padding:6px 12px;border-radius:999px;color:var(--unknown);background:#f9f0d7;font-size:.88rem;font-weight:730;white-space:normal;text-align:center}.marker.match{color:var(--match);background:#dff1e6}.marker.different{color:var(--different);background:#fae6de}
.endpoint{display:inline-block;margin:0 0 4px;padding:3px 8px;background:#edf5f1;border:1px solid var(--line);border-radius:6px;font:650 1rem/1.4 ui-monospace,SFMono-Regular,monospace;overflow-wrap:anywhere}
.notes{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:10px}.note h2{margin:0 0 .3em;font-size:1rem}.note p{margin:.2em 0;color:var(--muted);font-size:.9rem}
footer{margin-top:14px;border-top:1px solid var(--line);padding-top:8px;color:var(--muted);font-size:.83rem}
@media(max-width:560px){main{padding:12px}.notes,.decision{grid-template-columns:1fr}.decision{gap:6px}.marker{justify-self:start}.decision,.note{padding:13px}}
</style>
</head><body><main>
<header class="hero"><p class="eyebrow">Local diagnostic / Explicit endpoint</p><h1>Agent Preflight</h1><p>Check whether the listener at one loopback port belongs to the worktree you intend to use.</p></header>
<section class="decision" aria-labelledby="verdict">
<div><p class="eyebrow">Worktree evidence</p><h2 id="verdict">{{.Label}}</h2><code class="endpoint">{{.Endpoint}}</code><p>{{.Explanation}}</p></div>
<span class="marker {{.CSSState}}">{{.Label}}</span>
</section>
<div class="notes">
<section class="note"><h2>How to read this result</h2><p>{{.Limits}}</p></section>
<section class="note"><h2>Report privacy</h2><p>{{.Privacy}}</p></section>
</div>
<footer>{{.NoActions}}</footer>
</main></body></html>
`))
