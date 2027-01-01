package local

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"

	"github.com/AnotherOneDushnila/NetWatch/internal/check"
	"github.com/AnotherOneDushnila/NetWatch/internal/target"
)

// Структура для локальной проверки
type LocalCheck struct{}

type addrInfo struct {
	TunnelInterface net.Interface // Запоимнаем tun интерфейс
	Interface       net.Interface
	TunnelIP        net.IP // Валидный ip-адрес при tun интерфейсе
	IP              net.IP
	HasInterface    bool
	HasUp           bool
	HasRunning      bool
	HasLinkLocal    bool
	AddrError       error
}

// Чтоб лишний раз не пересоздавать
var (
	prefixes = []string{
		"tun", "tap", "utun", "wg", "gre", "sit", "ipip",
		"ipsec", "ppp", "vti", "xfrm", "tailscale", "zt", "wireguard",
	}

	virtualPrefixes = []string{
		"docker", "br-", "veth", "virbr", "vmnet", "vboxnet", "bridge100",
	}
)

// Отлавливаем докеры и виртуалки
func isVirtual(iface net.Interface) bool {
	for _, p := range virtualPrefixes {
		if strings.HasPrefix(iface.Name, p) {
			return true
		}
	}
	return false
}

func isTunnel(iface net.Interface) bool {
	if iface.Flags&net.FlagPointToPoint != 0 {
		return true
	}

	name := strings.ToLower(iface.Name)

	for _, p := range prefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}

	return false
}

// Ищет действующий не-loopback интерфейс с глобальным unicast IP-адресом.
// Из-за того, что на старых версиях golang (и пакета net соотвественно) флаг FlagRunning может
// вовсе не выставляться - рекоммендуется использовать версию go не ниже текущей (1.27.3 на момент написания комментария).
func validAddr(ifs []net.Interface) addrInfo {
	result := addrInfo{}

	for _, inter := range ifs {
		if inter.Flags&net.FlagLoopback != 0 || isVirtual(inter) {
			continue
		}

		result.HasInterface = true

		if inter.Flags&net.FlagUp == 0 {
			continue
		}

		result.HasUp = true

		if inter.Flags&net.FlagRunning == 0 {
			continue
		}

		result.HasRunning = true

		addrs, err := inter.Addrs()
		if err != nil {
			result.AddrError = errors.Join(result.AddrError, err)
			continue
		}

		for _, addr := range addrs {
			ipNet, ok := addr.(*net.IPNet)
			if !ok {
				continue
			}

			ip := ipNet.IP

			if ip.IsLinkLocalUnicast() && ip.To4() != nil {
				result.HasLinkLocal = true
				continue
			}

			if !ip.IsGlobalUnicast() {
				continue
			}

			if isTunnel(inter) {
				if result.TunnelIP == nil {
					result.TunnelInterface = inter
					result.TunnelIP = ip
				}
				continue
			}

			if result.IP == nil {
				result.Interface = inter
				result.IP = ip
			}
		}
	}

	return result
}

func (c LocalCheck) Run(_ context.Context, _ target.Target, s *check.State) check.Result {
	interfaces, err := net.Interfaces()

	if err != nil {
		return check.Result{
			Status: check.StatusFail,
			Code:   check.CodeInterfacesReadFailed,
			Detail: "Failed to retrieve network interfaces.",
			Err:    err,
		}
	}

	info := validAddr(interfaces)

	// Если у пользователя и физ интерфейс есть и условный впн параллельно висит
	if info.IP != nil && info.TunnelIP != nil {
		return check.Result{
			Status: check.StatusWarn,
			Code:   check.CodeTunnelActive,
			Detail: fmt.Sprintf("%s %s, tunnel %s %s: a tunnel is active, further results may be affected.",
				info.Interface.Name, info.IP, info.TunnelInterface.Name, info.TunnelIP),
		}
	}

	// База
	if info.IP != nil {
		return check.Result{
			Status: check.StatusOK,
			Detail: fmt.Sprintf("%s %s", info.Interface.Name, info.IP.String()),
		}
	}

	// Только туннельный интерфейс в доступе (аккуратничаем с ppp, ибо это не всегда условный впн)
	if info.TunnelIP != nil {
		return check.Result{
			Status: check.StatusWarn,
			Code:   check.CodeTunnelOnly,
			Detail: fmt.Sprintf("%s %s: only a tunnel or point-to-point address found. If you don't use PPPoE or a modem, check Wi-Fi or the network cable.",
				info.TunnelInterface.Name, info.TunnelIP),
		}
	}

	if !info.HasInterface {
		return check.Result{
			Status: check.StatusFail,
			Code:   check.CodeNoInterface,
			Detail: "No non-loopback network interfaces found.",
		}
	}

	if !info.HasUp {
		return check.Result{
			Status: check.StatusFail,
			Code:   check.CodeInterfaceDown,
			Detail: "No active interfaces found (disabled or no link).",
		}
	}

	if !info.HasRunning {
		return check.Result{
			Status: check.StatusFail,
			Code:   check.CodeInterfaceNotRunning,
			Detail: "No operationally active interfaces found.",
		}
	}

	if info.AddrError != nil {
		return check.Result{
			Status: check.StatusFail,
			Code:   check.CodeAddressReadFailed,
			Detail: "Failed to retrieve interface addresses.",
			Err:    info.AddrError,
		}
	}

	if info.HasLinkLocal {
		return check.Result{
			Status: check.StatusFail,
			Code:   check.CodeLinkLocalOnly,
			Detail: "Only link-local addresses found. Check DHCP configuration.",
		}
	}

	return check.Result{
		Status: check.StatusFail,
		Code:   check.CodeNoAddress,
		Detail: "No valid IP address on any active network interface. Check your Wi-Fi connection or Ethernet cable.",
	}
}

func (c LocalCheck) Applies(_ target.Target) bool {
	// Всегда true т.к. этот слой мы пропускать никак не можем

	return true
}

func (c LocalCheck) ID() string {
	return "local.interfaces"
}

func (c LocalCheck) Layer() check.Layer {
	return check.LayerLocal
}

var _ check.Check = (*LocalCheck)(nil) // проверОчка на верОчку
