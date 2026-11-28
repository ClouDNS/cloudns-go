package cloudns

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

type monitoringTestTransport func(*http.Request) (*http.Response, error)

func (f monitoringTestTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestMonitoringCheckLifecycle(t *testing.T) {
	old := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = old })
	const secret = "fake heartbeat secret"
	var calls int
	http.DefaultTransport = monitoringTestTransport(func(r *http.Request) (*http.Response, error) {
		calls++
		if err := r.ParseForm(); err != nil {
			t.Fatal(err)
		}
		if r.Method != http.MethodPost || r.Form.Get("sub-auth-id") != "42" || r.Form.Get("auth-password") != "password" {
			t.Fatalf("wrong request shape on call %d", calls)
		}
		var result string
		switch r.URL.Path {
		case "/monitoring/create.json":
			if r.Form.Get("state") != "0" || r.Form.Get("type") != "mail" || r.Form.Get("value") != "alerts@example.invalid" {
				t.Fatal("missing initial state or notification configuration")
			}
			result = `{"status":"Success","id":123,"heartbeat_url":"` + secret + `"}`
		case "/monitoring/get-monitoring-check.json":
			if r.Form.Get("id") != "123" {
				t.Fatal("missing check ID")
			}
			result = `{"id":"123","name":"heartbeat","check_type":"12","state":"0","status":"-1","heartbeat_url":"` + secret + `"}`
		case "/monitoring/update.json":
			if r.Form.Get("id") != "123" || r.Form.Get("open_port") != "0" || !r.Form.Has("path") || r.Form.Has("value") {
				t.Fatal("update lost an explicit zero or empty value or included notification settings")
			}
			result = `{"status":"Success"}`
		case "/monitoring/delete.json":
			result = `{"status":"Failed","statusDescription":"Invalid monitoring check."}`
		default:
			t.Fatalf("unexpected endpoint %s", r.URL.Path)
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(result)), Header: http.Header{}}, nil
	})
	client := Apiaccess{Subauthid: 42, Authpassword: "password"}
	ctx := context.Background()
	created, err := client.CreateMonitoringCheck(ctx, MonitoringCheck{Name: "heartbeat", CheckType: 12, Settings: map[string][]string{"state": {"0"}}}, "alerts@example.invalid")
	if err != nil || created.ID != 123 || created.HeartbeatURL != secret {
		t.Fatal("invalid create result", err)
	}
	read, err := client.ReadMonitoringCheck(ctx, created.ID)
	if err != nil || read.CheckType != 12 || read.HeartbeatURL != secret || read.Settings.Get("state") != "0" {
		t.Fatal("invalid read result", err)
	}
	read.Settings.Set("open_port", "0")
	read.Settings.Set("path", "")
	if err := client.UpdateMonitoringCheck(ctx, read); err != nil {
		t.Fatal(err)
	}
	if err := client.DeleteMonitoringCheck(ctx, created.ID); !errors.Is(err, ErrMonitoringCheckNotFound) {
		t.Fatal("missing check was not classified correctly", err)
	}
	if calls != 4 {
		t.Fatalf("expected four API calls, got %d", calls)
	}
}

func TestMonitoringReadKeepsGenericErrorsSeparateFromMissing(t *testing.T) {
	old := http.DefaultTransport
	t.Cleanup(func() { http.DefaultTransport = old })
	for _, result := range []string{
		`{"status":"Failed","statusDescription":"Restricted access!"}`,
		`{"status":"Failed","statusDescription":"Invalid request."}`,
		`{"status":"Failed","statusDescription":"echo canary credential"}`,
		`{"id":"456","name":"check","check_type":"18"}`,
		`{"id":"123","name":"check","check_type":"bad"}`,
	} {
		http.DefaultTransport = monitoringTestTransport(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(result)), Header: http.Header{}}, nil
		})
		_, err := (Apiaccess{}).ReadMonitoringCheck(context.Background(), 123)
		if err == nil || errors.Is(err, ErrMonitoringCheckNotFound) || strings.Contains(err.Error(), "canary credential") {
			t.Fatalf("unsafe read result: %v", err)
		}
	}
}
