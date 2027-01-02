package main

import (
	"context"
	"fmt"
	"os"

	"github.com/AnotherOneDushnila/NetWatch/internal/check"
	"github.com/AnotherOneDushnila/NetWatch/internal/checks/local"
	"github.com/AnotherOneDushnila/NetWatch/internal/runner"
	"github.com/AnotherOneDushnila/NetWatch/internal/target"
)

func ReadTarget() (target.Target, error) {
	if len(os.Args) < 2 {
		return target.Target{}, fmt.Errorf("target argument is required")
	}

	t, err := target.Parse(os.Args[1])
	if err != nil {
		return target.Target{}, err
	}

	return t, nil
}

// Пока что такого колхоза хватит
func main() {
	t, err := ReadTarget()
	if err != nil {
		fmt.Fprintln(os.Stderr, "Error:", err)
		os.Exit(1)
	}

	checkList := []check.Check{
		local.LocalCheck{},
		local.ProxyCheck{},
		local.ClockCheck{},
	}

	ctx := context.Background()

	res := runner.Run(ctx, checkList, t)

	fmt.Printf("%+v\n", res)

}
