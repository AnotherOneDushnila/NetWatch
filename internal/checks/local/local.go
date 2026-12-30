package local

import (
	"context"
	"errors"
	"fmt"
	"net"

	"github.com/AnotherOneDushnila/NetWatch/internal/check"
	"github.com/AnotherOneDushnila/NetWatch/internal/target"
)

type LocalCheck struct{}

type addrInfo struct {
	Interface    net.Interface
	IP           net.IP
	HasInterface bool
	HasUp        bool
	HasRunning   bool
	HasLinkLocal bool
	AddrError    error
}

// Ищет действующий не-loopback интерфейс с глобальным unicast IP-адресом.
func validAddr(ifs []net.Interface) addrInfo {
	result := addrInfo{}

	for _, inter := range ifs {
		if inter.Flags&net.FlagLoopback != 0 {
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

			if ip.IsLinkLocalUnicast() {
				result.HasLinkLocal = true
				continue
			}

			if !ip.IsGlobalUnicast() {
				continue
			}

			result.Interface = inter
			result.IP = ip

			return result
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

	if info.IP != nil {
		return check.Result{
			Status: check.StatusOK,
			Detail: fmt.Sprintf("%s %s", info.Interface.Name, info.IP.String()),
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
			Detail: "No administratively active interfaces found.",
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
		Detail: "No usable IP address found.",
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
