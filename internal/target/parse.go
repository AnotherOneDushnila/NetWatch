package target

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
)

type Kind int

const (
	KindDomain Kind = iota + 1
	KindIP
)

func (k Kind) ToString() string {
	switch k {
	default:
		return "unknown"
	case KindDomain:
		return "domain"
	case KindIP:
		return "ip"
	}
}

type Target struct {
	Kind Kind
	Host string     // домен (lowercase, без точки в конце) или строка IP
	IP   netip.Addr // валиден только при KindIP
	Port uint16     // 0 = не указан
	Raw  string     // исходный ввод
}

func Parse(input string) (Target, error) {
	raw := strings.TrimSpace(input)
	if raw == "" {
		return Target{}, errors.New("empty target")
	}

	s := raw
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil || u.Host == "" {
			return Target{}, fmt.Errorf("invalid url %q", raw)
		}
		s = u.Host // host[:port]; схему и путь пока отбрасываем
	}

	host, port, err := splitHostPort(s)
	if err != nil {
		return Target{}, err
	}

	if ip, err := netip.ParseAddr(host); err == nil {
		return Target{Kind: KindIP, Host: ip.String(), IP: ip, Port: port, Raw: raw}, nil
	}

	domain, err := normalizeDomain(host)
	if err != nil {
		return Target{}, err
	}
	return Target{Kind: KindDomain, Host: domain, Port: port, Raw: raw}, nil
}

func splitHostPort(s string) (string, uint16, error) {
	// голый IPv4/IPv6 без порта (::1 нельзя отдавать в SplitHostPort)
	if _, err := netip.ParseAddr(s); err == nil {
		return s, 0, nil
	}

	host, p, err := net.SplitHostPort(s)
	if err != nil {
		// порта нет: это должен быть простой домен
		if strings.ContainsAny(s, ":[]") {
			return "", 0, fmt.Errorf("invalid target %q", s)
		}
		return s, 0, nil
	}

	n, err := strconv.ParseUint(p, 10, 16)
	if err != nil || n == 0 {
		return "", 0, fmt.Errorf("invalid port %q", p)
	}
	return host, uint16(n), nil
}

func normalizeDomain(h string) (string, error) {
	h = strings.ToLower(strings.TrimSuffix(h, "."))
	if h == "" || len(h) > 253 {
		return "", fmt.Errorf("invalid domain length")
	}

	labels := strings.Split(h, ".")
	for _, l := range labels {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return "", fmt.Errorf("invalid domain label %q", l)
		}
		for i := 0; i < len(l); i++ {
			c := l[i]
			ok := c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_'
			if !ok {
				return "", fmt.Errorf("invalid character %q in domain", c)
			}
		}
	}

	// "999.1.1.1" или "1.2.3": похоже на кривой IP, а не на домен
	if isAllDigits(labels[len(labels)-1]) {
		return "", fmt.Errorf("invalid target %q: looks like a malformed IP", h)
	}
	return h, nil
}

func isAllDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return s != ""
}
