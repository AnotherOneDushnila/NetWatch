package runner

import (
	"context"
	"time"

	"github.com/AnotherOneDushnila/NetWatch/internal/check"
	"github.com/AnotherOneDushnila/NetWatch/internal/target"
)

func Run(ctx context.Context, checks []check.Check, t target.Target) []check.Result {
	var (
		results []check.Result
		state   check.State
	)

	for _, c := range checks {
		if c.Applies(t) {
			start := time.Now()
			testResult := c.Run(ctx, t, &state)
			testResult.CheckID = c.ID()
			testResult.Layer = c.Layer()
			testResult.Duration = time.Since(start)
			results = append(results, testResult)
		}
	}
	return results
}
