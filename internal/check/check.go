package check

import (
	"context"
	"time"

	"github.com/AnotherOneDushnila/NetWatch/internal/target"
)

type Layer int

const (
	LayerLocal    Layer = iota + 1 // интерфейсы, IP, прокси/VPN, время
	LayerLAN                       // шлюз, captive portal
	LayerInternet                  // голый TCP на IP, режим белых списков
	LayerDNS                       // резолверы, подмена
	LayerHost                      // ping, tcp, tls, http
)

// Коды для local
const (
	CodeInterfacesReadFailed = "interfaces_read_failed"
	CodeNoInterface          = "no_interface"
	CodeInterfaceDown        = "interface_down"
	CodeInterfaceNotRunning  = "interface_not_running"
	CodeLinkLocalOnly        = "link_local_only"
	CodeNoAddress            = "no_address"
	CodeAddressReadFailed    = "address_read_failed"
	CodeTunnelOnly           = "tunnel_interface_only"
	CodeTunnelActive         = "physical_and_tunnel_active"

	// Коды для clock и proxy
	CodeClockBehind = "clock_behind"
	CodeProxySet    = "proxy_set"
)

func (l Layer) String() string {
	switch l {
	default:
		return "unknown"
	case LayerLocal:
		return "local"
	case LayerLAN:
		return "lan"
	case LayerInternet:
		return "internet"
	case LayerDNS:
		return "dns"
	case LayerHost:
		return "host"
	}
}

type Status int

const (
	StatusUnknown Status = iota // проверка не отработала
	StatusOK
	StatusWarn // работает, но есть подозрение (VPN, прокси...)
	StatusFail
	StatusSkip // проверка не запускалась т.к. нижний слой упал или не применима
	StatusInfo // просто факт, без оценки
)

func (s Status) String() string {
	switch s {
	default:
		return "UNKNOWN"
	case StatusOK:
		return "OK"
	case StatusWarn:
		return "WARN"
	case StatusFail:
		return "FAIL"
	case StatusSkip:
		return "SKIP"
	case StatusInfo:
		return "INFO"
	}
}

// Result: что вернула одна проверка.
type Result struct {
	CheckID  string // "dns.system", "host.tcp"; runner заполняет сам
	Layer    Layer  // runner тянет Check.Layer()
	Status   Status
	Code     string // "timeout", "refused", "nxdomain"
	Detail   string // тонкости
	Err      error
	Duration time.Duration
}

// Абстрактный интерфейс проверки. Каждая реальная проверка реализует его.
type Check interface {
	ID() string
	Layer() Layer
	Applies(t target.Target) bool
	Run(ctx context.Context, t target.Target, s *State) Result
}

// State - факты, которые проверки передают друг другу (резолвнутые IP, режим сети и т.д.).
// Пока заглушка
type State struct{}
