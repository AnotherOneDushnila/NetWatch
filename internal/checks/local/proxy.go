package local

import (
	"context"
	"net/url"
	"os"
	"strings"

	"github.com/AnotherOneDushnila/NetWatch/internal/check"
	"github.com/AnotherOneDushnila/NetWatch/internal/target"
)

type ProxyCheck struct{}

// Показывает только схему и адрес прокси, т.е. отдаем только безопасное.
func sanitize(raw string) string {
	// Запоминаем, указал ли пользователь схему самостоятельно.
	hasScheme := strings.Contains(raw, "://")

	// Добавляем схему только для корректного парсинга.
	parseValue := raw
	if !hasScheme {
		parseValue = "http://" + raw
	}

	u, err := url.Parse(parseValue)
	if err != nil || u.Host == "" {
		return "(unparsable value)"
	}

	// Если схема отсутствовала, показываем только Host.
	if !hasScheme {
		return u.Host
	}

	safe := url.URL{
		Scheme: u.Scheme,
		Host:   u.Host,
	}

	return safe.String()
}

func proxyResult(getenv func(string) string) check.Result {
	var found []string

	for _, name := range []string{"HTTP_PROXY", "HTTPS_PROXY"} {
		value := getenv(name)
		if value == "" {
			value = getenv(strings.ToLower(name))
		}
		if value != "" {
			found = append(found, name+"="+sanitize(value))
		}
	}

	if len(found) == 0 {
		return check.Result{
			Status: check.StatusOK,
			Detail: "No proxy variables set.",
		}
	}

	return check.Result{
		Status: check.StatusWarn,
		Code:   check.CodeProxySet,
		Detail: strings.Join(found, ", ") + ": HTTP results may reflect the proxy.",
	}
}

func (с ProxyCheck) Run(context.Context, target.Target, *check.State) check.Result {
	return proxyResult(os.Getenv)
}

func (с ProxyCheck) Applies(target.Target) bool {
	return true
}

func (с ProxyCheck) ID() string {
	return "local.proxy"
}

func (с ProxyCheck) Layer() check.Layer {
	return check.LayerLocal
}

var _ check.Check = (*ProxyCheck)(nil)
