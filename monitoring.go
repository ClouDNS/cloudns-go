package cloudns

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/go-resty/resty/v2"
)

// ErrMonitoringCheckNotFound indicates that ClouDNS rejected a monitoring check ID.
var ErrMonitoringCheckNotFound = errors.New("monitoring check not found")

// MonitoringCheck is a standalone Monitoring check. Settings contains the
// type-specific API fields, with scalar values represented as strings.
type MonitoringCheck struct {
	ID           int
	Name         string
	CheckType    int
	Settings     url.Values
	HeartbeatURL string
}

// CreateMonitoringCheck creates a check and returns its ID and, for Heartbeat,
// the generated URL. A transport error does not imply that creation failed.
func (a Apiaccess) CreateMonitoringCheck(ctx context.Context, check MonitoringCheck, notificationEmail string) (MonitoringCheck, error) {
	fields := check.form()
	if notificationEmail != "" {
		fields.Set("type", "mail")
		fields.Set("value", notificationEmail)
	}
	result, err := a.monitoringRequest(ctx, "create", fields)
	if err != nil {
		return MonitoringCheck{}, err
	}
	check.ID, err = positiveMonitoringID(result["id"])
	if err != nil {
		return MonitoringCheck{}, errors.New("Monitoring create did not return a valid check ID")
	}
	check.HeartbeatURL, _ = monitoringScalar(result["heartbeat_url"])
	return check, nil
}

// ReadMonitoringCheck reads one check by its ID.
func (a Apiaccess) ReadMonitoringCheck(ctx context.Context, id int) (MonitoringCheck, error) {
	result, err := a.monitoringRequest(ctx, "get-monitoring-check", url.Values{"id": {strconv.Itoa(id)}})
	if err != nil {
		return MonitoringCheck{}, err
	}
	actualID, err := positiveMonitoringID(result["id"])
	name, _ := monitoringScalar(result["name"])
	checkType, typeErr := positiveMonitoringID(result["check_type"])
	if err != nil || typeErr != nil || actualID != id || name == "" {
		return MonitoringCheck{}, errors.New("Monitoring read returned an invalid check or a different ID")
	}
	check := MonitoringCheck{ID: id, Name: name, CheckType: checkType, Settings: url.Values{}}
	check.HeartbeatURL, _ = monitoringScalar(result["heartbeat_url"])
	for key, raw := range result {
		switch key {
		case "id", "name", "check_type", "heartbeat_url", "status", "last_heartbeat",
			"maintenance_mode", "custom_notification_subject", "notifications_repeat_interval":
			continue
		}
		if value, ok := monitoringScalar(raw); ok {
			check.Settings.Set(key, value)
		}
	}
	return check, nil
}

// UpdateMonitoringCheck replaces the editable settings on an existing check.
func (a Apiaccess) UpdateMonitoringCheck(ctx context.Context, check MonitoringCheck) error {
	_, err := a.monitoringRequest(ctx, "update", check.form())
	return err
}

// DeleteMonitoringCheck deletes the check with the given ID.
func (a Apiaccess) DeleteMonitoringCheck(ctx context.Context, id int) error {
	_, err := a.monitoringRequest(ctx, "delete", url.Values{"id": {strconv.Itoa(id)}})
	return err
}

func (c MonitoringCheck) form() url.Values {
	fields := url.Values{}
	for key, values := range c.Settings {
		fields[key] = values
	}
	fields.Set("name", c.Name)
	fields.Set("check_type", strconv.Itoa(c.CheckType))
	fields.Del("id")
	if c.ID > 0 {
		fields.Set("id", strconv.Itoa(c.ID))
	}
	return fields
}

func (a Apiaccess) monitoringRequest(ctx context.Context, operation string, fields url.Values) (map[string]json.RawMessage, error) {
	form := map[string]string{}
	for key, values := range fields {
		if len(values) != 0 {
			form[key] = values[0]
		}
	}
	delete(form, "auth-id")
	delete(form, "sub-auth-id")
	delete(form, "sub-auth-user")
	if a.Authid != 0 {
		form["auth-id"] = strconv.Itoa(a.Authid)
	} else {
		form["sub-auth-id"] = strconv.Itoa(a.Subauthid)
	}
	form["auth-password"] = a.Authpassword

	response, err := resty.New().SetTransport(http.DefaultTransport).SetTimeout(30*time.Second).
		SetRedirectPolicy(resty.NoRedirectPolicy()).R().SetContext(ctx).
		SetHeader("Accept", "application/json").SetFormData(form).
		Post(apiurl + "/monitoring/" + operation + ".json")
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("Monitoring %s request failed", operation)
	}
	if response.StatusCode() < 200 || response.StatusCode() >= 300 {
		return nil, fmt.Errorf("Monitoring %s returned HTTP %d", operation, response.StatusCode())
	}
	var result map[string]json.RawMessage
	if json.Unmarshal(response.Body(), &result) != nil || result == nil {
		return nil, fmt.Errorf("invalid Monitoring %s response", operation)
	}
	status, _ := monitoringScalar(result["status"])
	if status == "Failed" {
		description, _ := monitoringScalar(result["statusDescription"])
		switch description {
		case "Invalid monitoring check.", "Missing monitoring record.":
			if operation != "create" {
				return nil, ErrMonitoringCheckNotFound
			}
		case "Notification value is required for sub-users.":
			return nil, errors.New(description)
		case "Restricted access!", "You don't have permission to do that.":
			return nil, errors.New("Monitoring access denied")
		}
		// API responses can include credentials or user-supplied fields.
		return nil, fmt.Errorf("ClouDNS rejected Monitoring %s; check the request, API permissions, and plan quota", operation)
	}
	if operation != "get-monitoring-check" && status != "Success" {
		return nil, fmt.Errorf("unexpected Monitoring %s status", operation)
	}
	return result, nil
}

func positiveMonitoringID(data json.RawMessage) (int, error) {
	value, _ := monitoringScalar(data)
	id, err := strconv.Atoi(value)
	if err != nil || id <= 0 {
		return 0, errors.New("expected a positive integer")
	}
	return id, nil
}

func monitoringScalar(data json.RawMessage) (string, bool) {
	raw := strings.TrimSpace(string(data))
	if raw == "" || raw == "null" {
		return "", false
	}
	if raw[0] == '"' {
		var value string
		err := json.Unmarshal(data, &value)
		return value, err == nil
	}
	switch raw[0] {
	case '{', '[':
		return "", false
	default:
		return raw, true
	}
}
