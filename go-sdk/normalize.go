package valun

import (
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

const (
	// DefaultMandatePredicateHash is the canonical default mandate breach predicate digest.
	DefaultMandatePredicateHash = "7cbe79aab673d73c50a1e5b0d536ab8f491dd648cc6d4d7b1d48b9b3045db0c4"
	// DefaultMandateMinSeq is the inclusive lower bound on default mandate sequence numbers.
	DefaultMandateMinSeq int64 = 1
	// DefaultMandateMaxSeq is the inclusive upper bound on default mandate sequence numbers.
	DefaultMandateMaxSeq int64 = 4
)

// NormalizeDomain strictly validates and lowercases an ASCII FQDN matching
// Valun v1.2.1 `passport.normalize_domain`. Non-ASCII homoglyphs, whitespace,
// control characters, leading/trailing dots, empty labels, ports, brackets,
// and leading/trailing hyphens are rejected with E_INVALID_DOMAIN.
func NormalizeDomain(domain string) (string, error) {
	if len(domain) == 0 || len(domain) > 253 {
		return "", newError(ErrInvalidDomain, "domain must be 1..253 ASCII characters")
	}
	for i := 0; i < len(domain); i++ {
		c := domain[i]
		if c < 0x21 || c >= 0x7f {
			return "", newError(ErrInvalidDomain, "domain contains whitespace, control, or non-ASCII characters")
		}
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if !isAlphaNum && c != '.' && c != '-' {
			return "", newError(ErrInvalidDomain, "domain contains forbidden characters")
		}
	}
	if domain[0] == '.' || domain[len(domain)-1] == '.' || strings.Contains(domain, "..") {
		return "", newError(ErrInvalidDomain, "domain has invalid dot placement")
	}
	lower := strings.ToLower(domain)
	labels := strings.Split(lower, ".")
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 {
			return "", newError(ErrInvalidDomain, "domain label length must be 1..63")
		}
		if lbl[0] == '-' || lbl[len(lbl)-1] == '-' {
			return "", newError(ErrInvalidDomain, "domain label must not start or end with '-'")
		}
	}
	return lower, nil
}

// IsLoopbackHost reports whether host names the local loopback interface.
// IPv6-mapped IPv4 addresses are unmapped via net/netip so `::ffff:127.0.0.1`
// returns true while `::ffff:7f:1` (0.127.0.1) and `::ffff:10.0.0.1` return false.
func IsLoopbackHost(host string) bool {
	cleaned := strings.ToLower(strings.TrimSpace(host))
	if strings.HasPrefix(cleaned, "[") && strings.HasSuffix(cleaned, "]") {
		cleaned = cleaned[1 : len(cleaned)-1]
	}
	if cleaned == "localhost" {
		return true
	}
	addr, err := netip.ParseAddr(cleaned)
	if err != nil || addr.Zone() != "" {
		return false
	}
	if addr.Is4In6() {
		return addr.Unmap().IsLoopback()
	}
	return addr.IsLoopback()
}

// NormalizeRequestURL canonicalizes an HTTP(S) request URL for strict quote binding.
// It enforces http/https schemes, rejects control characters, backslashes,
// embedded credentials (userinfo), missing/empty hosts, and out-of-range ports,
// strips default ports (80/443), preserves IPv6 brackets, ensures a non-empty
// path ("/"), and strips any fragment.
func NormalizeRequestURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", newError(ErrInvalidURL, "request URL must be a non-empty string")
	}
	for i := 0; i < len(trimmed); i++ {
		c := trimmed[i]
		if c < 0x20 || c == 0x7f || c == '\\' {
			return "", newError(ErrInvalidURL, "request URL contains forbidden control character or backslash")
		}
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", wrapError(ErrInvalidURL, "malformed HTTP(S) request URL", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", newError(ErrInvalidURL, fmt.Sprintf("unsupported URL scheme %q", scheme))
	}
	if u.User != nil {
		return "", newError(ErrInvalidURL, "request URL must not include embedded credentials")
	}
	if u.Host == "" {
		return "", newError(ErrInvalidURL, "request URL is missing a host")
	}
	if strings.HasPrefix(u.Host, "[") {
		closeIdx := strings.IndexByte(u.Host, ']')
		if closeIdx <= 1 || (closeIdx+1 < len(u.Host) && u.Host[closeIdx+1] != ':') {
			return "", newError(ErrInvalidURL, "malformed bracketed IPv6 host literal")
		}
		addr, addrErr := netip.ParseAddr(u.Host[1:closeIdx])
		if addrErr != nil || !addr.Is6() || addr.Zone() != "" {
			return "", newError(ErrInvalidURL, "invalid IPv6 host literal")
		}
	} else if strings.ContainsAny(u.Host, "[]") {
		return "", newError(ErrInvalidURL, "unexpected bracket in request URL host")
	}
	hostname := strings.ToLower(u.Hostname())
	if hostname == "" {
		return "", newError(ErrInvalidURL, "request URL is missing a hostname")
	}
	port := u.Port()
	if port != "" {
		for i := 0; i < len(port); i++ {
			if port[i] < '0' || port[i] > '9' {
				return "", newError(ErrInvalidURL, "request URL port must be numeric")
			}
		}
		pNum, pErr := strconv.Atoi(port)
		if pErr != nil || pNum < 1 || pNum > 65535 {
			return "", newError(ErrInvalidURL, "request URL port out of range 1..65535")
		}
		port = strconv.Itoa(pNum)
	}
	defaultPort := "80"
	if scheme == "https" {
		defaultPort = "443"
	}
	hostOut := hostname
	if strings.Contains(hostOut, ":") && !strings.HasPrefix(hostOut, "[") {
		hostOut = "[" + hostOut + "]"
	}
	netloc := hostOut
	if port != "" && port != defaultPort {
		netloc = hostOut + ":" + port
	}
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	var b strings.Builder
	b.WriteString(scheme)
	b.WriteString("://")
	b.WriteString(netloc)
	b.WriteString(path)
	if u.RawQuery != "" {
		b.WriteByte('?')
		b.WriteString(u.RawQuery)
	}
	return b.String(), nil
}

// CheckRedirectOrigin validates an HTTP redirect target against the current
// normalized URL, blocking missing Location headers, HTTPS-to-HTTP downgrades,
// unpinned cross-origin redirects, and any cross-origin redirect while carrying
// PAYMENT-SIGNATURE.
func CheckRedirectOrigin(
	currentNormURL string,
	locationHeader string,
	allowedRedirectHosts map[string]struct{},
	carryingPayment bool,
) (string, bool, error) {
	loc := strings.TrimSpace(locationHeader)
	if loc == "" {
		return "", false, newError(ErrCrossHostRedirect, "redirect response missing Location header")
	}
	curU, err := url.Parse(currentNormURL)
	if err != nil {
		return "", false, wrapError(ErrCrossHostRedirect, "invalid current URL", err)
	}
	refU, err := url.Parse(loc)
	if err != nil {
		return "", false, wrapError(ErrCrossHostRedirect, "invalid redirect Location URL", err)
	}
	resolved := curU.ResolveReference(refU)
	targetNorm, err := NormalizeRequestURL(resolved.String())
	if err != nil {
		return "", false, wrapError(ErrCrossHostRedirect, "invalid resolved redirect URL", err)
	}
	tgtU, err := url.Parse(targetNorm)
	if err != nil {
		return "", false, wrapError(ErrCrossHostRedirect, "invalid target URL", err)
	}
	if strings.EqualFold(curU.Scheme, "https") && strings.EqualFold(tgtU.Scheme, "http") {
		return "", false, newError(ErrCrossHostRedirect, "blocked insecure HTTPS-to-HTTP redirect")
	}
	curOrigin := strings.ToLower(curU.Scheme + "://" + curU.Host)
	tgtOrigin := strings.ToLower(tgtU.Scheme + "://" + tgtU.Host)
	sameOrigin := curOrigin == tgtOrigin
	if !sameOrigin {
		tgtHost := strings.ToLower(tgtU.Host)
		_, hostPinned := allowedRedirectHosts[tgtHost]
		_, originPinned := allowedRedirectHosts[tgtOrigin]
		if carryingPayment {
			return "", false, newError(ErrCrossHostRedirect, "blocked cross-host redirect carrying PAYMENT-SIGNATURE")
		}
		if !hostPinned && !originPinned {
			return "", false, newError(ErrCrossHostRedirect, "blocked unpinned cross-host redirect")
		}
	}
	return targetNorm, sameOrigin, nil
}

// CheckMandateSeq enforces exact mandate sequence bounds (1 <= seq <= 4 for the
// default mandate breach predicate; 1 <= seq <= MaxI63 otherwise).
func CheckMandateSeq(seq int64, predicateHashHex string) error {
	maxSeq := int64(MaxI63)
	if strings.EqualFold(strings.TrimSpace(predicateHashHex), DefaultMandatePredicateHash) {
		maxSeq = DefaultMandateMaxSeq
	}
	if seq < DefaultMandateMinSeq || seq > maxSeq {
		return newError(
			ErrMandateSeqBounds,
			fmt.Sprintf("voucher seq %d outside mandate bounds [%d, %d]", seq, DefaultMandateMinSeq, maxSeq),
		)
	}
	return nil
}
