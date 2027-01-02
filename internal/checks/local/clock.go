package local

import (
	"context"
	"runtime/debug"
	"time"

	"github.com/AnotherOneDushnila/NetWatch/internal/check"
	"github.com/AnotherOneDushnila/NetWatch/internal/target"
)

type ClockCheck struct{}

func commitTime() (time.Time, bool) {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return time.Time{}, false
	}

	for _, s := range info.Settings {
		if s.Key == "vcs.time" {
			t, err := time.Parse(time.RFC3339, s.Value)
			return t, err == nil
		}
	}

	return time.Time{}, false
}

func clockResult(now, built time.Time, known bool) check.Result {
	if !known {
		return check.Result{
			Status: check.StatusInfo,
			Detail: "Clock not verified: no build timestamp.",
		}
	}

	// Сутки запаса.
	if now.Before(built.Add(-24 * time.Hour)) {
		return check.Result{
			Status: check.StatusWarn,
			Code:   check.CodeClockBehind,
			Detail: "System time is earlier than this build. Check date and time settings.",
		}
	}

	return check.Result{
		Status: check.StatusOK,
		Detail: now.Format(time.RFC3339),
	}
}

func (с ClockCheck) Run(context.Context, target.Target, *check.State) check.Result {
	built, known := commitTime()
	return clockResult(time.Now(), built, known)
}

func (с ClockCheck) Applies(target.Target) bool {
	return true
}

func (с ClockCheck) ID() string {
	return "local.clock"
}

func (с ClockCheck) Layer() check.Layer {
	return check.LayerLocal
}

var _ check.Check = (*ClockCheck)(nil)
