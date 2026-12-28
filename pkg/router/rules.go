package router

import (
	"net"
	"strings"
)

type Action byte

const (
	ActionAuto       Action = iota // Direct-First on Worker + automatic Relay failover (works for Google/Gemini/YouTube/Telegram)
	ActionForceRelay               // Force clean Relay/ProxyIP (ONLY Cloudflare-fronted AI & sanctioned sites that Workers can't reach directly)
	ActionBypass                   // Direct local connection (Iranian sites, LAN, localhost)
)

func (a Action) String() string {
	switch a {
	case ActionForceRelay:
		return "CF-Relay"
	case ActionBypass:
		return "Local/Bypass"
	default:
		return "Direct-First"
	}
}

// IMPORTANT: Cloudflare ProxyIPs ONLY proxy traffic for domains hosted behind Cloudflare.
// Non-Cloudflare sites (like Google/Gemini/AI Studio) MUST use Direct-First (ActionAuto),
// otherwise ProxyIP returns ERR_SSL_VERSION_OR_CIPHER_MISMATCH.
var defaultCFRelayDomains = []string{
	// OpenAI / ChatGPT (Cloudflare-fronted)
	"openai.com",
	"chatgpt.com",
	"oaistatic.com",
	"oaiusercontent.com",
	// Anthropic / Claude (Cloudflare-fronted)
	"claude.ai",
	"anthropic.com",
	// Other Cloudflare-fronted AI & Dev platforms
	"perplexity.ai",
	"grok.com",
	"x.ai",
	"poe.com",
	"character.ai",
	"cursor.com",
	"cursor.sh",
	"windsurf.com",
	"codeium.com",
	"discord.com",
	"discordapp.com",
	"coinbase.com",
	"npmjs.org",
}

var defaultIranDomains = []string{
	"digikala.com",
	"aparat.com",
	"varzesh3.com",
	"snapp.ir",
	"divar.ir",
	"torob.com",
	"filimo.com",
	"namava.ir",
	"telewebion.com",
	"cafebazaar.ir",
	"myket.ir",
	"shaparak.ir",
	"samanpr.ir",
	"bmi.ir",
	"bankmellat.ir",
	"tejaratbank.ir",
	"refah-bank.ir",
	"blu.bank",
	"nobitex.ir",
	"wallex.ir",
}

type Router struct {
	BypassIran bool
	AIRouting  bool
	aiDomains  []string
	irDomains  []string
}

func New(bypassIran, aiRouting bool, extraAIDomains []string) *Router {
	ai := make([]string, 0, len(defaultCFRelayDomains)+len(extraAIDomains))
	ai = append(ai, defaultCFRelayDomains...)
	for _, d := range extraAIDomains {
		if t := normalizeDomain(d); t != "" {
			ai = append(ai, t)
		}
	}
	return &Router{
		BypassIran: bypassIran,
		AIRouting:  aiRouting,
		aiDomains:  ai,
		irDomains:  defaultIranDomains,
	}
}

func normalizeDomain(h string) string {
	h = strings.TrimSpace(strings.ToLower(h))
	h = strings.TrimSuffix(h, ".")
	return h
}

func matchSuffix(host string, list []string) bool {
	for _, suf := range list {
		if host == suf || strings.HasSuffix(host, "."+suf) {
			return true
		}
	}
	return false
}

func isLocalOrPrivateIP(host string) bool {
	if host == "localhost" || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".lan") {
		return true
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast()
}

// Decide classifies a destination host into Bypass, ForceRelay (Cloudflare-fronted AI/Sanctioned), or Auto.
func (r *Router) Decide(host string) Action {
	h := normalizeDomain(host)
	if h == "" {
		return ActionAuto
	}
	if isLocalOrPrivateIP(h) {
		return ActionBypass
	}
	if r.BypassIran {
		if strings.HasSuffix(h, ".ir") || matchSuffix(h, r.irDomains) {
			return ActionBypass
		}
	}
	if r.AIRouting && matchSuffix(h, r.aiDomains) {
		return ActionForceRelay
	}
	return ActionAuto
}
